/*
 * LiteBlob S3 plugin - Stores LiteBlob objects in S3-compatible storage.
 * Copyright (C) 2026 Fabrika Charvat s.r.o. All rights reserved.
 * Developed by Partoska Laboratory team, <https://lab.partoska.com>
 *
 * MIT License
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 *
 * You can contact the author(s) via email at ask <at> partoska.com.
 */

// LiteBlob storage backend for S3 and S3-compatible object storage.
//
//   --store <bucket>[/<prefix>]   bodies:   <prefix><uuid>.<version>
//   --meta  <bucket>[/<prefix>]   metadata: <prefix><uuid>.ini
//
// Requests are signed with SigV4 (payloads included, so the server checks
// what arrived). A body smaller than part_size goes up in one PUT. From
// part_size on it streams as a multipart upload, one part at a time.
// A body never changes; the one PUT of the metadata
// that names it publishes a write (see <liteblob/plugin.h>). That PUT is
// conditional: "If-None-Match: *" makes creating exclusive, and "If-Match"
// notices another server that changed the object in between, also when it is
// deleted. Opening a store checks that the server honours them; where it does
// not, changes are only safe within one process. Opening a store for writing
// also tries to abort multipart uploads left over from crashes.

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Includes
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <liteblob/plugin.hpp>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <vector>

#include "http.hpp"
#include "s3.hpp"
#include "sigv4.hpp"
#include "xml.hpp"

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Definitions
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

namespace
{

namespace sdk = liteblob::sdk;
using sdk::status;

// Read buffer of a download.
constexpr std::size_t READ_BUFFER = 256 * 1024;
// Where a bucket or prefix keeps the id of its store.
constexpr const char *STORE_ID_KEY = ".store-id";
// Largest metadata blob read.
constexpr std::size_t MAX_META = 1024 * 1024;
// Largest listing page read.
constexpr std::size_t MAX_LIST = 16 * 1024 * 1024;
// Multipart uploads older than this are left over from crashes.
constexpr auto STALE_UPLOAD = std::chrono::hours (24);
// S3's limits on parts.
constexpr std::uint64_t MIN_PART = 5ull * 1024 * 1024;
constexpr std::uint64_t MAX_PART = 5ull * 1024 * 1024 * 1024;
// A part is held in memory, where 32-bit systems have less room.
constexpr std::uint64_t PART_ROOM
    = sizeof (std::size_t) < 8 ? 1ull * 1024 * 1024 * 1024 : MAX_PART;
constexpr std::size_t MAX_PARTS = 10000;

const std::set<std::string, std::less<>> OPTIONS
    = { "endpoint",      "region",     "access_key", "secret_key",
        "session_token", "addressing", "part_size",  "ca_file",
        "timeout",       "retries",    "legacy_tags" };

const std::string EMPTY_HASH = lbs3::sha256::hex ("");

std::string
env (const char *name)
{
  const char *value = std::getenv (name);
  return value != nullptr ? value : "";
}

// The option, else the first environment variable that is set, else
// fallback.
std::string
setting (const sdk::config &cfg, std::string_view key,
         std::initializer_list<const char *> vars, std::string fallback = "")
{
  if (auto it = cfg.options.find (key); it != cfg.options.end ())
    {
      return it->second;
    }
  for (const char *v : vars)
    {
      if (std::string value = env (v); !value.empty ())
        {
          return value;
        }
    }
  return fallback;
}

std::string
random_suffix ()
{
  thread_local std::mt19937_64 rng (
      std::random_device{}()
      ^ std::hash<std::thread::id>{}(std::this_thread::get_id ()));
  static constexpr char HEX[] = "0123456789abcdef";
  std::uint64_t v = rng ();
  std::string out (16, '0');
  for (char &c : out)
    {
      c = HEX[v & 0x0f];
      v >>= 4;
    }
  return out;
}

bool
is_2xx (long code)
{
  return code >= 200 && code < 300;
}

std::string
as_string (sdk::bytes b)
{
  return std::string (reinterpret_cast<const char *> (b.data ()), b.size ());
}

} // namespace

namespace
{

using lbs3::is_uuid;

class s3_backend;

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Definitions - writer and reader
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

class s3_writer : public sdk::writer
{
public:
  s3_writer (s3_backend &b, std::string key);
  ~s3_writer () override;

  status write (sdk::bytes data) override;
  status commit () override;

private:
  status flush_part ();

  s3_backend &_b;
  std::string _key;
  std::string _buffer; // Up to one part.
  std::string _upload_id;
  std::vector<std::string> _etags;
  bool _committed = false;
};

class s3_reader : public sdk::reader
{
public:
  s3_reader (s3_backend &b, std::string url, std::unique_ptr<lbs3::transfer> t,
             std::uint64_t skip)
      : _b (b), _url (std::move (url)), _t (std::move (t)), _skip (skip)
  {
  }

  status read (sdk::mutable_bytes buffer, std::size_t &size) override;

private:
  s3_backend &_b;
  std::string _url;
  std::unique_ptr<lbs3::transfer> _t; // Null for an empty range.
  std::uint64_t _skip; // Bytes still to drop (the server ignored Range).
};

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Definitions - backend
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

class s3_backend : public sdk::backend
{
public:
  s3_backend (const sdk::host &host, const sdk::config &cfg)
      : _host (host), _http (make_client_options (host, cfg))
  {
    _region = setting (cfg, "region",
                       { "S3_REGION", "AWS_REGION", "AWS_DEFAULT_REGION" },
                       "us-east-1");
    const std::string endpoint = setting (
        cfg, "endpoint",
        { "S3_ENDPOINT", "AWS_ENDPOINT_URL_S3", "AWS_ENDPOINT_URL" },
        "https://s3." + _region + ".amazonaws.com");
    _endpoint = lbs3::parse_endpoint (endpoint);
    _creds.access_key = setting (cfg, "access_key",
                                 { "S3_ACCESS_KEY", "AWS_ACCESS_KEY_ID" });
    _creds.secret_key = setting (cfg, "secret_key",
                                 { "S3_SECRET_KEY", "AWS_SECRET_ACCESS_KEY" });
    _creds.session_token = setting (
        cfg, "session_token", { "S3_SESSION_TOKEN", "AWS_SESSION_TOKEN" });
    if (_creds.access_key.empty () || _creds.secret_key.empty ())
      {
        throw std::runtime_error (
            "no credentials: set S3_ACCESS_KEY and S3_SECRET_KEY (or "
            "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY)");
      }

    _store = lbs3::parse_location (cfg.store);
    _meta = lbs3::parse_location (cfg.meta);
    if (_store.bucket == _meta.bucket
        && (_store.prefix.starts_with (_meta.prefix)
            || _meta.prefix.starts_with (_store.prefix)))
      {
        throw std::runtime_error (
            "store and meta must not overlap: use different buckets, or "
            "prefixes in one bucket such as photos/store and photos/meta");
      }

    const std::string addressing = cfg.option (
        "addressing",
        _endpoint.authority.ends_with ("amazonaws.com") ? "virtual" : "path");
    if (addressing != "path" && addressing != "virtual")
      {
        throw std::runtime_error ("addressing must be path or virtual");
      }
    _virtual = addressing == "virtual";

    const std::string part = cfg.option ("part_size", "8M");
    _part_size = lbs3::parse_size (part);
    if (_part_size < MIN_PART || _part_size > PART_ROOM)
      {
        throw std::runtime_error ("part_size must be 5M to "
                                  + std::to_string (PART_ROOM >> 30) + "G");
      }

    const std::string legacy = cfg.option ("legacy_tags", "no");
    if (legacy == "yes" || legacy == "true" || legacy == "on" || legacy == "1")
      {
        _legacy = true;
      }
    else if (legacy != "no" && legacy != "false" && legacy != "off"
             && legacy != "0")
      {
        throw std::runtime_error ("legacy_tags must be yes or no");
      }

    if (cfg.mode == LB_OPEN_READ)
      {
        // Only looking: no probe, no cleaning up.
        check_listing ();
      }
    else
      {
        check_access ();
        abort_stale_uploads ();
      }
    _host.info ("store " + location_text (_store) + ", meta "
                + location_text (_meta) + " at " + _endpoint.scheme
                + _endpoint.authority + ", part size "
                + std::to_string (_part_size >> 20) + " MiB"
                + (_legacy ? ", legacy tags" : ""));
    if (!_conditional)
      {
        _host.warn ("the server ignores If-None-Match; creating an object "
                    "is exclusive only within this process");
      }
    if (!_matches)
      {
        _host.warn ("the server ignores If-Match; let only one server write "
                    "to this store");
      }
    else if (!_deletes)
      {
        _host.warn ("the server does not delete with If-Match; when several "
                    "servers write to this store, deleting an object may "
                    "also delete what another one is just storing under its "
                    "id");
      }
    if (!_legacy && has_legacy_tags ())
      {
        _host.warn ("found tags stored by an earlier version of the plugin "
                    "under "
                    + location_text (_meta)
                    + "; set legacy_tags=yes to read them");
      }
  }

  status
  open_writer (std::string_view id, std::string_view version,
               std::unique_ptr<sdk::writer> &out) override
  {
    if (!sdk::is_body (id, version))
      {
        return status::invalid;
      }
    out = std::make_unique<s3_writer> (*this, body_key (id, version));
    return status::ok;
  }

  status
  open_reader (std::string_view id, std::string_view version,
               std::uint64_t offset,
               std::unique_ptr<sdk::reader> &out) override
  {
    if (!sdk::is_body (id, version))
      {
        return status::invalid;
      }
    const std::string key = body_key (id, version);
    for (int attempt = 0;; ++attempt)
      {
        std::vector<std::string> extra;
        if (offset > 0)
          {
            extra.push_back ("Range: bytes=" + std::to_string (offset) + "-");
          }
        const auto req
            = prepare ("GET", _store.bucket, key, {}, extra, EMPTY_HASH);
        auto t = std::make_unique<lbs3::transfer> (_http, "GET", req.url);
        for (const auto &h : req.headers)
          {
            t->header (h);
          }
        t->stream (READ_BUFFER);
        if (!t->start ())
          {
            return fail ("GET", req.url, t->error ());
          }
        t->wait_response ();
        const long code = t->status ();
        const bool failed = t->done () && !t->ok ();
        if (attempt < _http.retries ()
            && lbs3::retryable ("GET", failed ? 0 : code, t->code ()))
          {
            std::this_thread::sleep_for (std::chrono::milliseconds (250)
                                         * (1 << (2 * attempt)));
            continue;
          }
        if (failed)
          {
            return fail ("GET", req.url, t->error ());
          }
        if (code == 404)
          {
            return status::not_found;
          }
        if (code == 416)
          {
            out = std::make_unique<s3_reader> (*this, req.url, nullptr, 0);
            return status::ok;
          }
        if (code != 200 && code != 206)
          {
            return fail ("GET", req.url,
                         describe (code, t->error_response ()));
          }
        const std::uint64_t skip = code == 200 ? offset : 0;
        out = std::make_unique<s3_reader> (*this, req.url, std::move (t),
                                           skip);
        return status::ok;
      }
  }

  status
  stat (std::string_view id, std::string_view version,
        sdk::stat_info &out) override
  {
    if (!sdk::is_body (id, version))
      {
        return status::invalid;
      }
    const std::string key = body_key (id, version);
    auto r = call ("HEAD", _store.bucket, key);
    if (r.status == 404)
      {
        return status::not_found;
      }
    if (r.status != 200)
      {
        return fail ("HEAD", _store.bucket + "/" + key, r);
      }
    out.size = r.length.value_or (LB_SIZE_UNKNOWN);
    out.mtime_ms = r.mtime > 0 ? r.mtime * 1000 : 0;
    return status::ok;
  }

  // S3 deletes quietly: whether there was a body stays unknown.
  status
  remove_body (std::string_view id, std::string_view version) override
  {
    return sdk::is_body (id, version)
               ? remove_key (_store.bucket, body_key (id, version))
               : status::invalid;
  }

  status
  read_meta (std::string_view id, std::string &meta,
             std::string &revision) override
  {
    if (!is_uuid (id))
      {
        return status::invalid;
      }
    revision.clear ();
    // Earlier versions of the plugin stored tags under the bare id, as a
    // [tags] section that the core reads; with legacy_tags the next write
    // moves them to <id>.ini.
    for (const std::string &key : { meta_key (id), legacy_meta_key (id) })
      {
        const bool legacy = key != meta_key (id);
        if (legacy && !_legacy)
          {
            break;
          }
        auto r = call ("GET", _meta.bucket, key, {}, {}, nullptr, MAX_META);
        if (r.status == 200)
          {
            meta = std::move (r.body);
            if (!legacy && _matches)
              {
                revision = r.etag;
              }
            return status::ok;
          }
        if (r.status != 404)
          {
            return fail ("GET", _meta.bucket + "/" + key, r);
          }
      }
    return status::not_found;
  }

  // Writes <id>.ini. With legacy_tags a replace also deletes the tags an
  // earlier version of the plugin kept under the bare id; a failure there
  // only leaves a stale copy behind that <id>.ini now hides.
  status
  put_meta (std::string_view id, sdk::bytes meta, lb_put_mode mode,
            std::string_view revision) override
  {
    if (!is_uuid (id))
      {
        return status::invalid;
      }
    const status s = put_text (_meta.bucket, meta_key (id), as_string (meta),
                               mode, revision);
    if (s == status::ok && _legacy && mode != LB_PUT_CREATE)
      {
        remove_key (_meta.bucket, legacy_meta_key (id));
      }
    return s;
  }

  status
  read_store_id (lb_root root, std::string &id) override
  {
    const lbs3::location &loc = root == LB_ROOT_STORE ? _store : _meta;
    const std::string key = loc.prefix + STORE_ID_KEY;
    auto r = call ("GET", loc.bucket, key, {}, {}, nullptr, 1024);
    if (r.status != 200)
      {
        return r.status == 404 ? status::not_found
                               : fail ("GET", loc.bucket + "/" + key, r);
      }
    id = r.body.substr (0, r.body.find_first_of ("\r\n"));
    return status::ok;
  }

  status
  write_store_id (lb_root root, std::string_view id, lb_put_mode mode) override
  {
    const lbs3::location &loc = root == LB_ROOT_STORE ? _store : _meta;
    return put_text (loc.bucket, loc.prefix + STORE_ID_KEY,
                     std::string (id) + "\n", mode, "");
  }

  // Stores a small text in one step.
  status
  put_text (const std::string &bucket, const std::string &key,
            const std::string &data, lb_put_mode mode,
            std::string_view revision)
  {
    const bool create = mode == LB_PUT_CREATE;
    std::vector<std::string> h = { "Content-Type: text/plain; charset=utf-8" };
    if (create && _conditional)
      {
        h.push_back ("If-None-Match: *");
      }
    else if (create)
      {
        const auto there = call ("HEAD", bucket, key);
        if (there.status != 404)
          {
            return there.status == 200
                       ? status::exists
                       : fail ("HEAD", bucket + "/" + key, there);
          }
      }
    else if (!revision.empty ())
      {
        h.push_back ("If-Match: " + std::string (revision));
      }
    // Let the core look for the published version after a lost answer.
    // Repeating the PUT here could turn that answer into a 412.
    auto r = call ("PUT", bucket, key, {}, h, &data, MAX_META,
                   lbs3::retry_mode::publish);
    if (r.status == 412 || r.status == 409
        || (r.status == 404 && !revision.empty ()))
      {
        // 409: another conditional request was under way; 404: deleted.
        return create ? status::exists : status::conflict;
      }
    if (!is_2xx (r.status))
      {
        fail ("PUT", bucket + "/" + key, r);
        // Without a clear answer the server may have stored it.
        return r.status == 0 || r.status >= 500 ? status::uncertain
                                                : status::io;
      }
    return status::ok;
  }

  status
  remove_meta (std::string_view id, std::string_view revision) override
  {
    if (!is_uuid (id))
      {
        return status::invalid;
      }
    // The legacy key first: it must not take over from <id>.ini.
    if (_legacy)
      {
        if (const status s = remove_key (_meta.bucket, legacy_meta_key (id));
            s != status::ok)
          {
            return s;
          }
      }
    return remove_key (_meta.bucket, meta_key (id), revision);
  }

  // Without If-Match there can be no other server, so nobody has to ask
  // whether one has changed an object.
  bool
  single_writer () const override
  {
    return !_matches;
  }

  status
  list (const std::function<bool (std::string_view)> &fn) override
  {
    return list_after ("", fn);
  }

  // Ids with metadata and ids with a plain body, merged: both listings
  // come sorted by key, which here is sorted by id. Bodies are read only up
  // to the metadata in turn, as most have a version and are no object by
  // themselves; looking for the next plain one could read all of them.
  status
  list_after (std::string_view after,
              const std::function<bool (std::string_view)> &fn) override
  {
    pager metas (*this, _meta, after);
    pager bodies (*this, _store, after);
    std::string meta_id, last;
    const auto next_meta = [&]
      {
        while (metas.next ())
          {
            const std::string_view name = metas.name ();
            if (is_uuid (name.substr (0, 36))
                && (name.substr (36) == ".ini"
                    || (_legacy && name.size () == 36)))
              {
                meta_id = name.substr (0, 36);
                return;
              }
          }
        meta_id.clear ();
      };
    const auto found = [&] (std::string_view id)
      {
        if (id == last)
          {
            return true;
          }
        last = id;
        return fn (id);
      };
    next_meta ();
    bool more = bodies.next ();
    while (metas.ok ())
      {
        while (more && (meta_id.empty () || bodies.name () < meta_id))
          {
            if (is_uuid (bodies.name ()) && !found (bodies.name ()))
              {
                return status::ok;
              }
            more = bodies.next ();
          }
        if (!bodies.ok () || meta_id.empty ())
          {
            break;
          }
        if (!found (meta_id))
          {
            return status::ok;
          }
        next_meta ();
      }
    return metas.ok () && bodies.ok () ? status::ok : status::io;
  }

  status
  list_bodies (const body_fn &fn) override
  {
    pager bodies (*this, _store);
    while (bodies.next ())
      {
        const std::string_view name = bodies.name ();
        if (name.size () == 40 && name.ends_with (".ini")
            && is_uuid (name.substr (0, 36)))
          {
            // Its object passes for a missing one, and its body for unused.
            _host.error (_store.bucket + "/" + _store.prefix
                         + std::string (name)
                         + " is metadata among the bodies: its place is "
                         + _meta.bucket + "/" + _meta.prefix);
            return status::io;
          }
        std::string_view id, version;
        if (sdk::parse_body_name (name, id, version)
            && !fn (id, version, bodies.mtime_ms ()))
          {
            return status::ok;
          }
      }
    return bodies.ok () ? status::ok : status::io;
  }

  // For the writer.

  std::uint64_t
  part_size () const
  {
    return _part_size;
  }

  // Starts a multipart upload of a body.
  status
  create_upload (const std::string &key, std::string &upload_id)
  {
    const std::string empty;
    auto r = call ("POST", _store.bucket, key, { { "uploads", "" } },
                   { "Content-Type: application/octet-stream" }, &empty);
    if (r.status != 200)
      {
        return fail ("POST", _store.bucket + "/" + key, r);
      }
    upload_id
        = lbs3::xml_text (r.body, "InitiateMultipartUploadResult/UploadId");
    if (upload_id.empty ())
      {
        return fail ("POST", _store.bucket + "/" + key,
                     "no upload id in the answer");
      }
    return status::ok;
  }

  status
  upload_part (const std::string &key, const std::string &upload_id,
               int number, const std::string &data, std::string &etag)
  {
    auto r = call ("PUT", _store.bucket, key,
                   { { "partNumber", std::to_string (number) },
                     { "uploadId", upload_id } },
                   { "Content-Type: application/octet-stream" }, &data);
    if (r.status != 200 || r.etag.empty ())
      {
        return fail ("PUT",
                     _store.bucket + "/" + key + " (part "
                         + std::to_string (number) + ")",
                     r);
      }
    etag = r.etag;
    return status::ok;
  }

  void
  abort_upload (const std::string &key, const std::string &upload_id)
  {
    auto r
        = call ("DELETE", _store.bucket, key, { { "uploadId", upload_id } });
    if (!is_2xx (r.status) && r.status != 404)
      {
        _host.warn ("cannot abort the upload of " + _store.bucket + "/" + key
                    + ": " + describe (r));
      }
  }

  // Puts a body in one request.
  status
  put_body (const std::string &key, const std::string &data)
  {
    auto r = call ("PUT", _store.bucket, key, {},
                   { "Content-Type: application/octet-stream" }, &data);
    return is_2xx (r.status) ? status::ok
                             : fail ("PUT", _store.bucket + "/" + key, r);
  }

  // Completes a multipart upload.
  status
  complete_upload (const std::string &key, const std::string &upload_id,
                   const std::vector<std::string> &etags)
  {
    std::string xml = "<CompleteMultipartUpload>";
    for (std::size_t i = 0; i < etags.size (); ++i)
      {
        xml += "<Part><PartNumber>" + std::to_string (i + 1)
               + "</PartNumber><ETag>" + etags[i] + "</ETag></Part>";
      }
    xml += "</CompleteMultipartUpload>";
    auto r = call ("POST", _store.bucket, key, { { "uploadId", upload_id } },
                   { "Content-Type: application/xml" }, &xml);
    if (r.status != 200)
      {
        return fail ("POST", _store.bucket + "/" + key, r);
      }
    if (!lbs3::upload_complete (r.body))
      {
        return fail ("POST", _store.bucket + "/" + key,
                     "multipart upload not confirmed: "
                         + describe (r.status, r.body));
      }
    return status::ok;
  }

  status
  fail (const char *method, const std::string &what,
        const std::string &error) const
  {
    _host.error (std::string (method) + " " + what + ": " + error);
    return status::io;
  }

  status
  fail (const char *method, const std::string &what,
        const lbs3::client::reply &r) const
  {
    return fail (method, what, describe (r));
  }

  static std::string
  describe (long status, const std::string &error_body)
  {
    std::string text = "HTTP " + std::to_string (status);
    const std::string code = lbs3::xml_text (error_body, "Error/Code");
    const std::string message = lbs3::xml_text (error_body, "Error/Message");
    if (!code.empty ())
      {
        text += " " + code;
      }
    if (!message.empty ())
      {
        text += ": " + message;
      }
    return text;
  }

  static std::string
  describe (const lbs3::client::reply &r)
  {
    return r.status != 0 ? describe (r.status, r.error_body) : r.error;
  }

private:
  struct prepared
  {
    std::string url;
    std::vector<std::string> headers;
  };

  status
  remove_key (const std::string &bucket, const std::string &key,
              std::string_view revision = {})
  {
    std::vector<std::string> h;
    if (!revision.empty () && _deletes)
      {
        h.push_back ("If-Match: " + std::string (revision));
      }
    auto r = call ("DELETE", bucket, key, {}, h);
    if (!h.empty () && (r.status == 412 || r.status == 409))
      {
        return status::conflict;
      }
    return is_2xx (r.status) || r.status == 404
               ? status::ok
               : fail ("DELETE", bucket + "/" + key, r);
  }

  // Walks the keys directly under a location, a page at a time, from the
  // one after the given name on.
  class pager
  {
  public:
    pager (s3_backend &b, const lbs3::location &loc,
           std::string_view after = {})
        : _b (b), _loc (loc), _after (after)
    {
    }

    // Moves to the next key; false at the end or after a failure.
    bool
    next ()
    {
      while (++_at >= _page.items.size ())
        {
          if (_last || !_ok)
            {
              return false;
            }
          fetch ();
        }
      return true;
    }
    // The key without the prefix.
    std::string_view
    name () const
    {
      return std::string_view (_page.items[_at].key)
          .substr (_loc.prefix.size ());
    }
    std::int64_t
    mtime_ms () const
    {
      return _page.items[_at].mtime_ms;
    }
    // Whether every page could be read.
    bool
    ok () const
    {
      return _ok;
    }

  private:
    void
    fetch ()
    {
      _page.items.clear ();
      _at = static_cast<std::size_t> (-1);
      lbs3::query_list q = { { "list-type", "2" },
                             { "prefix", _loc.prefix },
                             { "delimiter", "/" } };
      if (!_page.next.empty ())
        {
          q.emplace_back ("continuation-token", _page.next);
        }
      else if (!_after.empty ())
        {
          q.emplace_back ("start-after", _loc.prefix + _after);
        }
      const std::string what = _loc.bucket + " (list)";
      auto r = _b.call ("GET", _loc.bucket, "", q, {}, nullptr, MAX_LIST);
      if (r.status != 200)
        {
          _b.fail ("GET", what, r);
          _ok = false;
          return;
        }
      auto page = lbs3::parse_listing (r.body, _loc.prefix);
      if (!page || (!page->next.empty () && page->next == _page.next))
        {
          _b.fail ("GET", what,
                   "the listing is not readable: "
                       + describe (r.status, r.body));
          _ok = false;
          return;
        }
      _page = std::move (*page);
      _last = _page.next.empty ();
    }

    s3_backend &_b;
    const lbs3::location &_loc;
    std::string _after;
    lbs3::listing _page;
    std::size_t _at = static_cast<std::size_t> (-1);
    bool _last = false;
    bool _ok = true;
  };

  static lbs3::client_options
  make_client_options (const sdk::host &host, const sdk::config &cfg)
  {
    for (const auto &[key, value] : cfg.options)
      {
        if (!OPTIONS.contains (key))
          {
            throw std::runtime_error (
                "unknown option '" + key
                + "' (known: endpoint, region, access_key, secret_key, "
                  "session_token, addressing, part_size, ca_file, timeout, "
                  "retries, legacy_tags)");
          }
      }
    lbs3::client_options o;
    o.ca_file = cfg.option ("ca_file", "");
    const std::string timeout = cfg.option ("timeout", "10");
    char *end = nullptr;
    const long seconds = std::strtol (timeout.c_str (), &end, 10);
    if (end == timeout.c_str () || *end != '\0' || seconds < 1
        || seconds > 3600)
      {
        throw std::runtime_error ("timeout must be 1 to 3600 seconds");
      }
    o.connect_timeout_ms = seconds * 1000;
    const std::string retries = cfg.option ("retries", "3");
    if (retries.size () != 1 || retries[0] < '0' || retries[0] > '6')
      {
        throw std::runtime_error ("retries must be 0 to 6");
      }
    o.retries = retries[0] - '0';
    o.on_retry
        = [host] (const std::string &what) { host.warn ("retrying " + what); };
    return o;
  }

  static std::string
  location_text (const lbs3::location &loc)
  {
    return loc.prefix.empty ()
               ? loc.bucket
               : loc.bucket + "/"
                     + loc.prefix.substr (0, loc.prefix.size () - 1);
  }

  std::string
  body_key (std::string_view id, std::string_view version) const
  {
    return _store.prefix + sdk::body_name (id, version);
  }

  std::string
  meta_key (std::string_view id) const
  {
    return _meta.prefix + std::string (id) + ".ini";
  }

  // Where earlier versions of the plugin kept the tags. Store and meta do
  // not overlap, so this is never a body's key.
  std::string
  legacy_meta_key (std::string_view id) const
  {
    return _meta.prefix + std::string (id);
  }

  // URL and signed headers of a request.
  prepared
  prepare (const std::string &method, const std::string &bucket,
           std::string_view key, const lbs3::query_list &query,
           const std::vector<std::string> &extra,
           const std::string &payload_hash) const
  {
    const lbs3::target t = lbs3::resolve (_endpoint, _virtual, bucket, key);
    lbs3::signable s;
    s.method = method;
    s.host = t.host;
    s.path = t.path;
    s.query = query;
    s.payload_hash = payload_hash;
    for (const auto &line : extra)
      {
        const std::size_t colon = line.find (':');
        std::string value = line.substr (colon + 1);
        s.headers.emplace_back (line.substr (0, colon), value);
      }
    prepared p;
    const std::string q = lbs3::canonical_query (query);
    p.url = t.url + (q.empty () ? "" : "?" + q);
    p.headers = extra;
    for (auto &h : lbs3::sign (_creds, _region, s, std::time (nullptr)))
      {
        p.headers.push_back (std::move (h));
      }
    return p;
  }

  // A signed request with an optional body.
  lbs3::client::reply
  call (const std::string &method, const std::string &bucket,
        std::string_view key, const lbs3::query_list &query = {},
        const std::vector<std::string> &extra = {},
        const std::string *body = nullptr, std::size_t max_body = 1024 * 1024,
        lbs3::retry_mode mode = lbs3::retry_mode::normal)
  {
    const auto p
        = prepare (method, bucket, key, query, extra,
                   body != nullptr ? lbs3::sha256::hex (*body) : EMPTY_HASH);
    return _http.request (method, p.url, p.headers, body, max_body, mode);
  }

  // Checks both locations (bucket there, credentials right) and whether
  // the server honours If-None-Match and If-Match; once per process and
  // store.
  void
  check_access ()
  {
    static std::mutex mutex;
    static std::map<std::string, std::tuple<bool, bool, bool>> known;
    const std::string id = _endpoint.authority + "/" + _store.bucket + "/"
                           + _store.prefix + " " + _meta.bucket + "/"
                           + _meta.prefix;
    {
      std::lock_guard<std::mutex> guard (mutex);
      if (auto it = known.find (id); it != known.end ())
        {
          std::tie (_conditional, _matches, _deletes) = it->second;
          return;
        }
    }
    check_listing ();
    const std::string key
        = _store.prefix + ".liteblob-probe-" + random_suffix ();
    const std::string data = "probe";
    const std::string other = "If-Match: \"00000000000000000000000000000000\"";
    const std::vector<std::string> h
        = { "Content-Type: text/plain", "If-None-Match: *" };
    auto first = call ("PUT", _store.bucket, key, {}, h, &data);
    if (!is_2xx (first.status))
      {
        throw std::runtime_error ("cannot write to " + location_text (_store)
                                  + ": " + describe (first));
      }
    auto second = call ("PUT", _store.bucket, key, {}, h, &data);
    _conditional = second.status == 412;
    auto third = call ("PUT", _store.bucket, key, {},
                       { "Content-Type: text/plain", other }, &data);
    _matches = third.status == 412;
    // A server may ignore the condition here, and delete, or refuse it.
    auto fourth = call ("DELETE", _store.bucket, key, {}, { other });
    _deletes = fourth.status == 412;
    call ("DELETE", _store.bucket, key);
    std::lock_guard<std::mutex> guard (mutex);
    known[id] = { _conditional, _matches, _deletes };
  }

  void
  check_listing ()
  {
    auto list = call ("GET", _meta.bucket, "",
                      { { "list-type", "2" },
                        { "prefix", _meta.prefix },
                        { "max-keys", "1" } });
    if (list.status != 200)
      {
        throw std::runtime_error ("cannot list " + location_text (_meta) + ": "
                                  + describe (list));
      }
    if (!lbs3::parse_listing (list.body, _meta.prefix))
      {
        throw std::runtime_error ("unreadable listing of "
                                  + location_text (_meta) + ": "
                                  + describe (list.status, list.body));
      }
  }

  // Whether the first keys of the metadata location include tags of an earlier
  // version of the plugin (a bare id). A hint only: it looks at one page.
  bool
  has_legacy_tags ()
  {
    auto r = call ("GET", _meta.bucket, "",
                   { { "list-type", "2" },
                     { "prefix", _meta.prefix },
                     { "max-keys", "1000" } },
                   {}, nullptr, MAX_LIST);
    const auto page = lbs3::parse_listing (r.body, _meta.prefix);
    if (page)
      {
        for (const auto &item : page->items)
          {
            const std::string_view key = item.key;
            if (is_uuid (key.substr (_meta.prefix.size ())))
              {
                return true;
              }
          }
      }
    return false;
  }

  // Aborts multipart uploads of ours older than a day.
  void
  abort_stale_uploads ()
  {
    auto r = call ("GET", _store.bucket, "",
                   { { "uploads", "" }, { "prefix", _store.prefix } }, {},
                   nullptr, MAX_LIST);
    if (r.status != 200)
      {
        return; // Not every server lists uploads; nothing to clean then.
      }
    const auto now = std::time (nullptr);
    std::string key, upload_id;
    std::vector<std::pair<std::string, std::string>> stale;
    lbs3::xml_walk (
        r.body,
        [&] (const std::string &path, const std::string &text)
          {
            if (path == "ListMultipartUploadsResult/Upload/Key")
              {
                key = text;
              }
            else if (path == "ListMultipartUploadsResult/Upload/UploadId")
              {
                upload_id = text;
              }
            else if (path == "ListMultipartUploadsResult/Upload/Initiated")
              {
                const std::int64_t t = lbs3::parse_iso8601 (text);
                const std::string_view k (key);
                std::string_view id, version;
                if (t > 0 && now - t > STALE_UPLOAD.count () * 3600
                    && k.starts_with (_store.prefix)
                    && sdk::parse_body_name (k.substr (_store.prefix.size ()),
                                             id, version))
                  {
                    stale.emplace_back (key, upload_id);
                  }
              }
            return true;
          });
    for (const auto &[k, u] : stale)
      {
        call ("DELETE", _store.bucket, k, { { "uploadId", u } });
      }
  }

  sdk::host _host;
  lbs3::client _http;
  std::string _region;
  lbs3::endpoint _endpoint;
  lbs3::credentials _creds;
  lbs3::location _store;
  lbs3::location _meta;
  bool _virtual = false;
  std::uint64_t _part_size = 0;
  bool _conditional = true; // The server honours If-None-Match.
  bool _matches = true;     // The server honours If-Match on PUT.
  bool _deletes = true;     // And on DELETE.
  bool _legacy = false;     // legacy_tags: read tags under the bare id too.
};

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Definitions - writer and reader
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

s3_writer::s3_writer (s3_backend &b, std::string key)
    : _b (b), _key (std::move (key))
{
}

s3_writer::~s3_writer ()
{
  if (!_upload_id.empty () && !_committed)
    {
      _b.abort_upload (_key, _upload_id);
    }
}

status
s3_writer::flush_part ()
{
  if (_upload_id.empty ())
    {
      if (const status s = _b.create_upload (_key, _upload_id);
          s != status::ok)
        {
          return s;
        }
    }
  if (_etags.size () == MAX_PARTS)
    {
      return _b.fail ("PUT", _key, "more than 10000 parts; raise part_size");
    }
  std::string etag;
  const status s = _b.upload_part (
      _key, _upload_id, static_cast<int> (_etags.size () + 1), _buffer, etag);
  if (s != status::ok)
    {
      return s;
    }
  _etags.push_back (std::move (etag));
  _buffer.clear ();
  return status::ok;
}

status
s3_writer::write (sdk::bytes data)
{
  const char *p = reinterpret_cast<const char *> (data.data ());
  std::size_t n = data.size ();
  while (n > 0)
    {
      if (_buffer.capacity () == 0)
        {
          _buffer.reserve (static_cast<std::size_t> (
              std::min<std::uint64_t> (_b.part_size (), 1024 * 1024)));
        }
      const std::size_t room
          = static_cast<std::size_t> (_b.part_size () - _buffer.size ());
      const std::size_t take = std::min (room, n);
      _buffer.append (p, take);
      p += take;
      n -= take;
      if (_buffer.size () == _b.part_size ())
        {
          if (const status s = flush_part (); s != status::ok)
            {
              return s;
            }
        }
    }
  return status::ok;
}

status
s3_writer::commit ()
{
  if (_upload_id.empty ())
    {
      return _b.put_body (_key, _buffer);
    }
  if (!_buffer.empty ())
    {
      if (const status s = flush_part (); s != status::ok)
        {
          return s;
        }
    }
  const status s = _b.complete_upload (_key, _upload_id, _etags);
  _committed = s == status::ok;
  return s;
}

status
s3_reader::read (sdk::mutable_bytes buffer, std::size_t &size)
{
  size = 0;
  if (!_t || buffer.empty ())
    {
      return status::ok;
    }
  auto *p = reinterpret_cast<char *> (buffer.data ());
  while (_skip > 0)
    {
      const std::size_t n
          = _t->read (p, static_cast<std::size_t> (
                             std::min<std::uint64_t> (_skip, buffer.size ())));
      if (n == 0)
        {
          break;
        }
      _skip -= n;
    }
  size = _t->read (p, buffer.size ());
  if (size == 0 && !_t->ok ())
    {
      return _b.fail ("GET", _url, _t->error ());
    }
  return status::ok;
}

} // namespace

LITEBLOB_PLUGIN (s3_backend, "s3", LB_S3_VERSION)
