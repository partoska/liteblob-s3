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

// Tests of the S3 plugin. Offline: SHA-256, HMAC, SigV4 (AWS's published
// examples), XML, names. With S3_TEST_STORE set to a bucket (or
// bucket/prefix) the conformance kit and the s3.* tests run against the
// server of S3_ENDPOINT (S3_REGION, S3_ACCESS_KEY, S3_SECRET_KEY), each
// test under its own prefix lbtest-<run>-<n>/ in S3_TEST_STORE and
// S3_TEST_META (default: the store bucket), deleted at the end.

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Includes
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

#include <atomic>
#include <cstdlib>
#include <liteblob/liteblob.hpp>
#include <liteblob/testing/conformance.hpp>
#include <liteblob/testing/lbtest.hpp>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <vector>

#include "http.hpp"
#include "s3.hpp"
#include "sigv4.hpp"
#include "xml.hpp"

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Definitions - offline tests
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

namespace
{

using liteblob::testing::detail::pattern;
using liteblob::testing::detail::put_object;
using liteblob::testing::detail::read_object;

std::string
hex (const lbs3::sha256::digest &d)
{
  return lbs3::to_hex (d.data (), d.size ());
}

LB_TEST (sha256_vectors)
{
  LB_CHECK_EQ (
      lbs3::sha256::hex (""),
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  LB_CHECK_EQ (
      lbs3::sha256::hex ("abc"),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  LB_CHECK_EQ (
      lbs3::sha256::hex (
          "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  // A million a's in uneven pieces.
  lbs3::sha256 h;
  const std::string a (1000, 'a');
  std::size_t done = 0;
  for (std::size_t piece = 1; done < 1000000; piece = piece * 7 % 997 + 1)
    {
      const std::size_t n = std::min (piece, 1000000 - done);
      h.update (std::string_view (a).substr (0, n));
      done += n;
    }
  LB_CHECK_EQ (
      hex (h.finish ()),
      "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

LB_TEST (hmac_rfc4231)
{
  LB_CHECK_EQ (
      hex (lbs3::hmac_sha256 (std::string (20, '\x0b'), "Hi There")),
      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
  LB_CHECK_EQ (
      hex (lbs3::hmac_sha256 ("Jefe", "what do ya want for nothing?")),
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
  LB_CHECK_EQ (
      hex (lbs3::hmac_sha256 (
          std::string (131, '\xaa'),
          "Test Using Larger Than Block-Size Key - Hash Key First")),
      "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
}

// The examples of AWS's "Signature Calculations for the Authorization
// Header" for S3.
const lbs3::credentials EXAMPLE_KEYS
    = { "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "" };
constexpr std::time_t EXAMPLE_TIME = 1369353600; // 2013-05-24T00:00:00Z.

std::string
signature_of (const lbs3::signable &req)
{
  const auto lines = lbs3::sign (EXAMPLE_KEYS, "us-east-1", req, EXAMPLE_TIME);
  const std::string &auth = lines.at (0);
  return auth.substr (auth.find ("Signature=") + 10);
}

LB_TEST (sigv4_aws_examples)
{
  lbs3::signable get;
  get.method = "GET";
  get.host = "examplebucket.s3.amazonaws.com";
  get.path = "/test.txt";
  get.headers = { { "Range", "bytes=0-9" } };
  get.payload_hash = lbs3::sha256::hex ("");
  LB_CHECK_EQ (
      signature_of (get),
      "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");
  const auto lines = lbs3::sign (EXAMPLE_KEYS, "us-east-1", get, EXAMPLE_TIME);
  LB_CHECK (lines.at (0).find ("Credential=AKIAIOSFODNN7EXAMPLE/20130524/"
                               "us-east-1/s3/aws4_request")
            != std::string::npos);
  LB_CHECK (lines.at (0).find (
                "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date")
            != std::string::npos);
  LB_CHECK_EQ (lines.at (1), "x-amz-date: 20130524T000000Z");

  lbs3::signable put;
  put.method = "PUT";
  put.host = "examplebucket.s3.amazonaws.com";
  put.path = "/" + lbs3::uri_encode ("test$file.text", true);
  put.headers = { { "Date", "Fri, 24 May 2013 00:00:00 GMT" },
                  { "x-amz-storage-class", "REDUCED_REDUNDANCY" } };
  put.payload_hash = lbs3::sha256::hex ("Welcome to Amazon S3.");
  LB_CHECK_EQ (
      put.payload_hash,
      "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072");
  LB_CHECK_EQ (
      signature_of (put),
      "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd");

  lbs3::signable lifecycle;
  lifecycle.method = "GET";
  lifecycle.host = "examplebucket.s3.amazonaws.com";
  lifecycle.path = "/";
  lifecycle.query = { { "lifecycle", "" } };
  lifecycle.payload_hash = lbs3::sha256::hex ("");
  LB_CHECK_EQ (
      signature_of (lifecycle),
      "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543");

  lbs3::signable list;
  list.method = "GET";
  list.host = "examplebucket.s3.amazonaws.com";
  list.path = "/";
  list.query = { { "prefix", "J" }, { "max-keys", "2" } };
  list.payload_hash = lbs3::sha256::hex ("");
  LB_CHECK_EQ (
      signature_of (list),
      "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7");
}

LB_TEST (sigv4_session_token)
{
  lbs3::signable req;
  req.method = "GET";
  req.host = "h";
  req.path = "/";
  req.payload_hash = lbs3::sha256::hex ("");
  lbs3::credentials creds = EXAMPLE_KEYS;
  creds.session_token = "token/with+chars";
  const auto lines = lbs3::sign (creds, "eu-west-1", req, EXAMPLE_TIME);
  LB_REQUIRE_EQ (lines.size (), std::size_t (4));
  LB_CHECK_EQ (lines[3], "x-amz-security-token: token/with+chars");
  LB_CHECK (lines[0].find ("x-amz-security-token") != std::string::npos);
}

LB_TEST (uri_encoding)
{
  LB_CHECK_EQ (lbs3::uri_encode ("a b/c~d_e.f-g", true), "a%20b/c~d_e.f-g");
  LB_CHECK_EQ (lbs3::uri_encode ("a/b+c=d", false), "a%2Fb%2Bc%3Dd");
  LB_CHECK_EQ (lbs3::uri_encode ("\xc3\xa9", false), "%C3%A9");
  LB_CHECK_EQ (
      lbs3::canonical_query (
          { { "prefix", "a b" }, { "list-type", "2" }, { "uploads", "" } }),
      "list-type=2&prefix=a%20b&uploads=");
}

LB_TEST (xml_reading)
{
  const std::string list
      = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
        "<Name>b</Name><IsTruncated>true</IsTruncated>"
        "<!-- a comment <Key>no</Key> -->"
        "<Contents><Key>p/a&amp;b</Key><Size>1</Size></Contents>"
        "<s3:Contents><s3:Key><![CDATA[p/<c>]]></s3:Key></s3:Contents>"
        "<Contents><Key>&#x41;&#66;&lt;</Key><Owner/></Contents>"
        "<NextContinuationToken>t+1/=</NextContinuationToken>"
        "</ListBucketResult>";
  std::vector<std::string> keys;
  std::string token;
  bool truncated = false;
  LB_CHECK (lbs3::xml_walk (
      list,
      [&] (const std::string &path, const std::string &text)
        {
          if (path == "ListBucketResult/Contents/Key")
            {
              keys.push_back (text);
            }
          else if (path == "ListBucketResult/NextContinuationToken")
            {
              token = text;
            }
          else if (path == "ListBucketResult/IsTruncated")
            {
              truncated = text == "true";
            }
          return true;
        }));
  LB_CHECK ((keys == std::vector<std::string>{ "p/a&b", "p/<c>", "AB<" }));
  LB_CHECK_EQ (token, "t+1/=");
  LB_CHECK (truncated);
  LB_CHECK_EQ (lbs3::xml_text ("<Error><Code>NoSuchBucket</Code><Message>"
                               "The bucket &quot;x&quot; is not there"
                               "</Message></Error>",
                               "Error/Message"),
               "The bucket \"x\" is not there");
  LB_CHECK (!lbs3::xml_walk ("<!DOCTYPE x [<!ENTITY e \"boom\">]><x>&e;</x>",
                             [] (const std::string &, const std::string &)
                               { return true; }));
  LB_CHECK (!lbs3::xml_walk ("<a><b></a>",
                             [] (const std::string &, const std::string &)
                               { return true; }));
  LB_CHECK_EQ (lbs3::xml_decode ("&#233;&#x1F600;&bogus;"),
               "\xc3\xa9\xf0\x9f\x98\x80&bogus;");
}

// A 200 may be the start of an error answer. Only the complete result
// confirms that there is a body to publish.
LB_TEST (multipart_result)
{
  const std::string result = " \n<?xml version=\"1.0\"?>"
                             "<CompleteMultipartUploadResult xmlns=\"urn:s3\">"
                             "<Key>p/a</Key><ETag>&quot;abc-2&quot;</ETag>"
                             "</CompleteMultipartUploadResult>";
  LB_CHECK (lbs3::upload_complete (result));
  LB_CHECK (lbs3::upload_complete ("<s:CompleteMultipartUploadResult>"
                                   "<s:ETag>abc</s:ETag>"
                                   "</s:CompleteMultipartUploadResult>"));
  LB_CHECK (!lbs3::upload_complete (result + "<Error/>"));
  LB_CHECK (!lbs3::upload_complete (result + "junk"));
  LB_CHECK (!lbs3::upload_complete (result.substr (0, result.size () - 1)));
  for (const char *answer :
       { "", " \n", "<Error><Code>InternalError</Code></Error>",
         "<Error xmlns=\"urn:s3\"><Code>InternalError</Code></Error>",
         "<s:Error><s:Code>InternalError</s:Code></s:Error>",
         "<CompleteMultipartUploadResult/>",
         "<CompleteMultipartUploadResult><ETag/>"
         "</CompleteMultipartUploadResult>",
         "<CompleteMultipartUploadResult><ETag>abc</ETag><Error/>"
         "</CompleteMultipartUploadResult>" })
    {
      LB_CHECK (!lbs3::upload_complete (answer));
    }
}

// An error or a partial listing cannot stand for an empty or final page.
LB_TEST (listing_pages)
{
  const auto page = lbs3::parse_listing (
      "<ListBucketResult xmlns=\"urn:s3\"><IsTruncated>true</IsTruncated>"
      "<Contents><Key>p/one</Key></Contents>"
      "<Contents><LastModified>2000-02-29T12:34:56Z</LastModified>"
      "<Key>p/two&amp;three</Key></Contents>"
      "<NextContinuationToken>t+1/=</NextContinuationToken>"
      "</ListBucketResult>",
      "p/");
  LB_REQUIRE (page);
  LB_REQUIRE_EQ (page->items.size (), 2u);
  LB_CHECK_EQ (page->items[0].mtime_ms, 0);
  LB_CHECK_EQ (page->items[1].key, "p/two&three");
  LB_CHECK_EQ (page->items[1].mtime_ms, 951827696000LL);
  LB_CHECK_EQ (page->next, "t+1/=");
  const std::string last = "<s:ListBucketResult><s:IsTruncated>false"
                           "</s:IsTruncated></s:ListBucketResult>";
  const auto empty = lbs3::parse_listing (last, "p/");
  LB_REQUIRE (empty);
  LB_CHECK (empty->items.empty ());
  LB_CHECK (empty->next.empty ());
  LB_CHECK (!lbs3::parse_listing ("<Error><Code>SlowDown</Code></Error>", ""));
  LB_CHECK (!lbs3::parse_listing (last + last, ""));
  LB_CHECK (!lbs3::parse_listing ("<ListBucketResult/>", ""));
  LB_CHECK (!lbs3::parse_listing ("<ListBucketResult><IsTruncated>maybe"
                                  "</IsTruncated></ListBucketResult>",
                                  ""));
  LB_CHECK (!lbs3::parse_listing ("<ListBucketResult><IsTruncated>true"
                                  "</IsTruncated></ListBucketResult>",
                                  ""));
  for (const char *bad :
       { "<Contents/>", "<Contents><Key>elsewhere</Key></Contents>",
         "<Contents><Key>p/a</Key><Key>p/b</Key></Contents>", "<Error/>",
         "<IsTruncated>true</IsTruncated>",
         "<NextContinuationToken>x</NextContinuationToken>" })
    {
      const std::string doc
          = std::string ("<ListBucketResult>") + bad
            + "<IsTruncated>false</IsTruncated></ListBucketResult>";
      LB_CHECK (!lbs3::parse_listing (doc, "p/"));
    }
}

// A gateway error may hide a successful metadata PUT. A 412 on a retry
// would then let the host discard a body that is already in use.
LB_TEST (publication_retries)
{
  const auto publish = lbs3::retry_mode::publish;
  for (long code : { 500, 502, 503, 504 })
    {
      LB_CHECK (!lbs3::retryable ("PUT", code, CURLE_OK, publish));
      LB_CHECK (lbs3::retryable ("PUT", code, CURLE_OK));
    }
  for (auto error : { CURLE_GOT_NOTHING, CURLE_OPERATION_TIMEDOUT,
                      CURLE_RECV_ERROR, CURLE_PARTIAL_FILE, CURLE_SEND_ERROR })
    {
      LB_CHECK (!lbs3::retryable ("PUT", 0, error, publish));
      LB_CHECK (lbs3::retryable ("PUT", 0, error));
    }
  LB_CHECK (lbs3::retryable ("PUT", 0, CURLE_COULDNT_CONNECT, publish));
  LB_CHECK (lbs3::retryable ("PUT", 429, CURLE_OK, publish));
  LB_CHECK (!lbs3::retryable ("PUT", 412, CURLE_OK, publish));
  LB_CHECK (!lbs3::retryable ("POST", 502, CURLE_OK));
  LB_CHECK (!lbs3::retryable ("POST", 504, CURLE_OK));
}

LB_TEST (names_and_locations)
{
  LB_CHECK (lbs3::is_uuid ("0190f5e2-7c3a-7d1e-9b2a-5c6d7e8f3fa1"));
  LB_CHECK (!lbs3::is_uuid ("0190F5E2-7c3a-7d1e-9b2a-5c6d7e8f3fa1"));
  LB_CHECK (!lbs3::is_uuid ("0190f5e2-7c3a-7d1e-9b2a-5c6d7e8f3fa1.ini"));

  auto loc = lbs3::parse_location ("photos");
  LB_CHECK_EQ (loc.bucket, "photos");
  LB_CHECK_EQ (loc.prefix, "");
  loc = lbs3::parse_location ("photos/2026/store");
  LB_CHECK_EQ (loc.bucket, "photos");
  LB_CHECK_EQ (loc.prefix, "2026/store/");
  bool threw = false;
  try
    {
      lbs3::parse_location ("bad bucket!");
    }
  catch (const std::runtime_error &)
    {
      threw = true;
    }
  LB_CHECK (threw);

  auto ep = lbs3::parse_endpoint ("https://s3.example.com:443/");
  LB_CHECK_EQ (ep.authority, "s3.example.com");
  auto t = lbs3::resolve (ep, false, "b", "p/0190f5e2 x");
  LB_CHECK_EQ (t.url, "https://s3.example.com/b/p/0190f5e2%20x");
  LB_CHECK_EQ (t.host, "s3.example.com");
  LB_CHECK_EQ (t.path, "/b/p/0190f5e2%20x");
  t = lbs3::resolve (ep, true, "b", "k");
  LB_CHECK_EQ (t.url, "https://b.s3.example.com/k");
  ep = lbs3::parse_endpoint ("http://127.0.0.1:9000/base");
  t = lbs3::resolve (ep, false, "b", "");
  LB_CHECK_EQ (t.url, "http://127.0.0.1:9000/base/b/");
  LB_CHECK_EQ (t.host, "127.0.0.1:9000");

  LB_CHECK_EQ (lbs3::parse_iso8601 ("2013-05-24T00:00:00.000Z"),
               std::int64_t (1369353600));
  LB_CHECK_EQ (lbs3::parse_iso8601 ("2000-02-29T12:34:56Z"),
               std::int64_t (951827696));
  LB_CHECK_EQ (lbs3::parse_iso8601 ("yesterday"), std::int64_t (-1));
  LB_CHECK_EQ (lbs3::parse_size ("8M"), std::uint64_t (8) << 20);
  LB_CHECK_EQ (lbs3::parse_size ("5242880"), std::uint64_t (5242880));
  LB_CHECK_EQ (lbs3::parse_size ("1G"), std::uint64_t (1) << 30);
  LB_CHECK_EQ (lbs3::parse_size ("8Q"), std::uint64_t (0));
}

LB_TEST (s3_bad_options)
{
  const auto opens = [] (liteblob::config cfg)
    {
      cfg.plugin = LB_S3_PLUGIN;
      return liteblob::store::open (cfg).ok ();
    };
  liteblob::config cfg;
  cfg.store = "photos/store";
  cfg.meta = "photos/meta";
  // Nothing listens there: what is checked fails before any request.
  cfg.options["endpoint"] = "http://127.0.0.1:9";
  cfg.options["access_key"] = "a";
  cfg.options["secret_key"] = "b";
  cfg.options["timeout"] = "1";
  cfg.options["retries"] = "0";
  LB_CHECK (!opens (cfg)); // Nobody answers.
  cfg.options["part_szie"] = "8M";
  LB_CHECK (!opens (cfg));
  cfg.options.erase ("part_szie");
  cfg.options["part_size"] = "1M";
  LB_CHECK (!opens (cfg));
  if (sizeof (std::size_t) < 8)
    {
      // More than one buffer can hold there.
      cfg.options["part_size"] = "4G";
      liteblob::config large = cfg;
      large.plugin = LB_S3_PLUGIN;
      auto st = liteblob::store::open (large);
      LB_REQUIRE (!st);
      LB_CHECK (st.err ().what ().find ("5M to 1G") != std::string::npos);
    }
  cfg.options["part_size"] = "8M";
  cfg.options["legacy_tags"] = "maybe";
  LB_CHECK (!opens (cfg));
  cfg.options.erase ("legacy_tags");
  cfg.options["addressing"] = "dns";
  LB_CHECK (!opens (cfg));
  cfg.options.erase ("addressing");
  cfg.options["endpoint"] = "ftp://127.0.0.1:9";
  LB_CHECK (!opens (cfg));
  cfg.options["endpoint"] = "http://127.0.0.1:9";
  cfg.meta = "photos/store/meta";
  LB_CHECK (!opens (cfg));
  cfg.meta = "photos";
  LB_CHECK (!opens (cfg));
}

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Definitions - tests against a server
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

lbs3::location g_store; // S3_TEST_STORE.
lbs3::location g_meta;  // S3_TEST_META.
std::string g_run;      // Random name part of this run.
std::atomic<int> g_counter{ 0 };
std::mutex g_mutex;
std::vector<std::string> g_prefixes; // To delete at the end.

std::string
env (const char *name, const char *fallback = "")
{
  const char *v = std::getenv (name);
  return v != nullptr && *v != '\0' ? v : fallback;
}

// A config for an empty store under new prefixes.
liteblob::config
fresh_config (const std::string &part_size = "")
{
  const std::string name
      = "lbtest-" + g_run + "-" + std::to_string (++g_counter);
  {
    std::lock_guard<std::mutex> guard (g_mutex);
    g_prefixes.push_back (name);
  }
  liteblob::config cfg;
  cfg.plugin = LB_S3_PLUGIN;
  cfg.store = g_store.bucket + "/" + g_store.prefix + name + "/store";
  cfg.meta = g_meta.bucket + "/" + g_meta.prefix + name + "/meta";
  if (!part_size.empty ())
    {
      cfg.options["part_size"] = part_size;
    }
  cfg.log = liteblob::stdio_log (liteblob::log_level::warn);
  return cfg;
}

std::shared_ptr<liteblob::store>
open_store (const liteblob::config &cfg)
{
  auto st = liteblob::store::open (cfg);
  if (!st)
    {
      lbtest::print (stderr, "  cannot open: " + st.err ().what () + "\n");
    }
  LB_REQUIRE (st.ok ());
  return *st;
}

// Signed requests for cleaning up.
struct cleaner
{
  lbs3::client http{ []
                       {
                         lbs3::client_options o;
                         o.retries = 3;
                         return o;
                       }() };
  lbs3::credentials creds{ env ("S3_ACCESS_KEY"), env ("S3_SECRET_KEY"),
                           env ("S3_SESSION_TOKEN") };
  std::string region = env ("S3_REGION", "us-east-1");
  lbs3::endpoint ep = lbs3::parse_endpoint (env (
      "S3_ENDPOINT", ("https://s3." + region + ".amazonaws.com").c_str ()));

  lbs3::client::reply
  call (const std::string &method, const std::string &bucket,
        const std::string &key, const lbs3::query_list &query = {})
  {
    const auto t = lbs3::resolve (ep, false, bucket, key);
    lbs3::signable s;
    s.method = method;
    s.host = t.host;
    s.path = t.path;
    s.query = query;
    s.payload_hash = lbs3::sha256::hex ("");
    const std::string q = lbs3::canonical_query (query);
    return http.request (method, t.url + (q.empty () ? "" : "?" + q),
                         lbs3::sign (creds, region, s, std::time (nullptr)),
                         nullptr, 16 * 1024 * 1024);
  }

  // Stores body under key, as a client other than the plugin would.
  lbs3::client::reply
  put (const std::string &bucket, const std::string &key,
       const std::string &body)
  {
    const auto t = lbs3::resolve (ep, false, bucket, key);
    lbs3::signable s;
    s.method = "PUT";
    s.host = t.host;
    s.path = t.path;
    s.headers = { { "content-type", "application/octet-stream" } };
    s.payload_hash = lbs3::sha256::hex (body);
    auto headers = lbs3::sign (creds, region, s, std::time (nullptr));
    headers.push_back ("Content-Type: application/octet-stream");
    return http.request ("PUT", t.url, headers, &body);
  }

  // Deletes every key and upload under prefix.
  void
  remove_all (const std::string &bucket, const std::string &prefix)
  {
    auto u = call ("GET", bucket, "",
                   { { "uploads", "" }, { "prefix", prefix } });
    std::string key;
    lbs3::xml_walk (
        u.body,
        [&] (const std::string &path, const std::string &text)
          {
            if (path == "ListMultipartUploadsResult/Upload/Key")
              {
                key = text;
              }
            else if (path == "ListMultipartUploadsResult/Upload/UploadId")
              {
                call ("DELETE", bucket, key, { { "uploadId", text } });
              }
            return true;
          });
    for (;;)
      {
        auto r = call ("GET", bucket, "",
                       { { "list-type", "2" }, { "prefix", prefix } });
        std::vector<std::string> keys;
        lbs3::xml_walk (r.body,
                        [&] (const std::string &path, const std::string &text)
                          {
                            if (path == "ListBucketResult/Contents/Key")
                              {
                                keys.push_back (text);
                              }
                            return true;
                          });
        if (keys.empty ())
          {
            return;
          }
        for (const auto &k : keys)
          {
            auto d = call ("DELETE", bucket, k);
            if (d.status != 204 && d.status != 200)
              {
                lbtest::print (stderr, "cannot delete " + bucket + "/" + k
                                           + ": HTTP "
                                           + std::to_string (d.status) + "\n");
                return;
              }
          }
      }
  }
};

void
remove_prefixes ()
{
  cleaner c;
  for (const auto &p : g_prefixes)
    {
      c.remove_all (g_store.bucket, g_store.prefix + p + "/");
      c.remove_all (g_meta.bucket, g_meta.prefix + p + "/");
    }
}

void
add_server_tests ()
{
  liteblob::testing::add_conformance_tests ("s3",
                                            [] { return fresh_config (); });

  // Bodies next to the metadata of another store would all look unused:
  // the two locations carry the same id, and others are refused.
  lbtest::add ("s3.refuses_other_metadata",
               []
                 {
                   auto cfg = fresh_config ();
                   const std::string id = liteblob::new_id ();
                   put_object (*open_store (cfg), id, "mine");
                   auto wrong = cfg;
                   wrong.meta += "-other";
                   for (int i = 0; i < 2; ++i)
                     {
                       // First without metadata, then with that of another
                       // store.
                       const auto st = liteblob::store::open (wrong);
                       LB_REQUIRE (!st);
                       LB_CHECK_EQ (st.code (), liteblob::errc::invalid);
                       auto other = wrong;
                       other.store += "-other";
                       put_object (*open_store (other), id, "theirs");
                     }
                   LB_CHECK (read_object (*open_store (cfg), id) == "mine");
                   wrong.adopt = true;
                   LB_CHECK (liteblob::store::open (wrong).ok ());
                 });

  // Metadata among the bodies: its object passes for a missing one.
  lbtest::add ("s3.metadata_among_the_bodies",
               []
                 {
                   const auto cfg = fresh_config ();
                   const std::string id = liteblob::new_id ();
                   auto st = open_store (cfg);
                   put_object (*st, id, "kept");
                   LB_CHECK (st->confirm ().ok ());
                   const auto at = lbs3::parse_location (cfg.store);
                   const std::string key = at.prefix + id + ".ini";
                   cleaner c;
                   LB_REQUIRE_EQ (c.put (at.bucket, key, "x").status, 200L);
                   LB_CHECK_EQ (st->confirm ().code (), liteblob::errc::io);
                   liteblob::sweep_options o;
                   o.min_age_ms = 0;
                   LB_CHECK_EQ (st->sweep (o).code (), liteblob::errc::io);
                   c.call ("DELETE", at.bucket, key);
                   LB_CHECK (st->confirm ().ok ());
                 });

  lbtest::add ("s3.read_only",
               []
                 {
                   auto cfg = fresh_config ();
                   const std::string id = liteblob::new_id ();
                   put_object (*open_store (cfg), id, "kept");
                   cfg.read_only = true;
                   const auto st = open_store (cfg);
                   LB_CHECK (read_object (*st, id) == "kept");
                   LB_CHECK_EQ (st->put (id).code (),
                                liteblob::errc::unsupported);
                   // Nor are other locations marked, which would refuse to
                   // take part in a store of their own later.
                   auto other = cfg;
                   other.store += "-ro";
                   other.meta += "-ro";
                   open_store (other);
                   other.meta += "2";
                   other.read_only = false;
                   LB_CHECK (liteblob::store::open (other).ok ());
                 });

  // 12 MiB with 5 MiB parts: a multipart upload of three parts, read back
  // whole and in a range that spans parts.
  lbtest::add ("s3.multipart",
               []
                 {
                   auto cfg = fresh_config ("5M");
                   cfg.limit = 64ull * 1024 * 1024;
                   auto st = open_store (cfg);
                   const std::string data = pattern (12 * 1024 * 1024 + 7, 3);
                   const std::string id = liteblob::new_id ();
                   auto info = put_object (*st, id, data, {}, 256 * 1024);
                   LB_CHECK_EQ (info.size, data.size ());
                   LB_CHECK (read_object (*st, id) == data);
                   const std::uint64_t at = 5 * 1024 * 1024 - 100;
                   auto part = st->get (id, at, 300);
                   LB_REQUIRE (part.ok ());
                   auto bytes = part->read_all ();
                   LB_REQUIRE (bytes.ok ());
                   LB_CHECK (*bytes == data.substr (at, 300));
                 });

  // Creating over an existing object fails for multipart uploads too, and
  // leaves the first one; replacing says that it replaced.
  lbtest::add (
      "s3.multipart_create_and_replace",
      []
        {
          auto cfg = fresh_config ("5M");
          cfg.limit = 64ull * 1024 * 1024;
          auto st = open_store (cfg);
          const std::string first = pattern (6 * 1024 * 1024, 1);
          const std::string second = pattern (6 * 1024 * 1024, 2);
          const std::string id = liteblob::new_id ();
          put_object (*st, id, first);
          auto up = st->put (id, {}, liteblob::write_mode::create);
          LB_REQUIRE (up.ok ());
          LB_REQUIRE (up->write (second.data (), second.size ()).ok ());
          auto info = up->commit ();
          LB_REQUIRE (!info.ok ());
          LB_CHECK (info.err ().code == liteblob::errc::exists);
          LB_CHECK (read_object (*st, id) == first);
          auto again = st->put (id);
          LB_REQUIRE (again.ok ());
          LB_REQUIRE (again->write (second.data (), second.size ()).ok ());
          LB_REQUIRE (again->commit ().ok ());
          LB_CHECK (again->replaced ());
          LB_CHECK (read_object (*st, id) == second);
        });

  // An upload dropped half way leaves no object behind.
  lbtest::add ("s3.abandoned_upload",
               []
                 {
                   auto cfg = fresh_config ("5M");
                   cfg.limit = 64ull * 1024 * 1024;
                   auto st = open_store (cfg);
                   const std::string id = liteblob::new_id ();
                   {
                     auto up = st->put (id);
                     LB_REQUIRE (up.ok ());
                     const std::string data = pattern (6 * 1024 * 1024, 4);
                     LB_REQUIRE (up->write (data.data (), data.size ()).ok ());
                   }
                   LB_CHECK (!st->head (id).ok ());
                   auto ids = st->list ();
                   LB_REQUIRE (ids.ok ());
                   LB_CHECK (ids->empty ());
                 });

  // Objects written by earlier versions of the plugin, whose tags are under
  // the bare id: with legacy_tags readable with their tags, moved to
  // <id>.ini by the next tag update or replacement, and deleted whole.
  lbtest::add (
      "s3.legacy_tags",
      []
        {
          auto cfg = fresh_config ();
          cfg.options["legacy_tags"] = "yes";
          const auto store = lbs3::parse_location (cfg.store);
          const auto tags = lbs3::parse_location (cfg.meta);
          cleaner c;
          const std::string tagged = liteblob::new_id ();
          const std::string replaced = liteblob::new_id ();
          const std::string removed = liteblob::new_id ();
          const std::string untagged = liteblob::new_id ();
          for (const auto &id : { tagged, replaced, removed, untagged })
            {
              LB_REQUIRE_EQ (
                  c.put (store.bucket, store.prefix + id, "old " + id).status,
                  200);
              if (id != untagged)
                {
                  LB_REQUIRE_EQ (c.put (tags.bucket, tags.prefix + id,
                                        "[tags]\nuser=u-" + id + "\n")
                                     .status,
                                 200);
                }
            }
          // Objects written without store marks: adopted once.
          cfg.adopt = true;
          auto st = open_store (cfg);
          auto ids = st->list ();
          LB_REQUIRE (ids.ok ());
          LB_CHECK_EQ (ids->size (), 4u);

          auto info = st->head (tagged);
          LB_REQUIRE (info.ok ());
          LB_CHECK_EQ (info->size, ("old " + tagged).size ());
          LB_CHECK_EQ (info->tags.at ("user"), "u-" + tagged);
          LB_CHECK_EQ (read_object (*st, tagged), "old " + tagged);
          info = st->head (untagged);
          LB_REQUIRE (info.ok ());
          LB_CHECK (info->tags.empty ());

          auto updated = st->update_tags (tagged, { { "event", "e1" } });
          LB_REQUIRE (updated.ok ());
          LB_CHECK_EQ (
              c.call ("GET", tags.bucket, tags.prefix + tagged).status, 404);
          LB_CHECK_EQ (
              c.call ("GET", tags.bucket, tags.prefix + tagged + ".ini")
                  .status,
              200);
          info = st->head (tagged);
          LB_REQUIRE (info.ok ());
          LB_CHECK_EQ (info->tags.at ("user"), "u-" + tagged);
          LB_CHECK_EQ (info->tags.at ("event"), "e1");

          liteblob::write_options o;
          o.tags = { { "kind", "new" } };
          put_object (*st, replaced, "new", o);
          LB_CHECK_EQ (
              c.call ("GET", tags.bucket, tags.prefix + replaced).status, 404);
          info = st->head (replaced);
          LB_REQUIRE (info.ok ());
          LB_CHECK_EQ (info->tags.size (), 1u);
          LB_CHECK_EQ (info->tags.at ("kind"), "new");

          LB_REQUIRE (st->remove (removed).ok ());
          LB_CHECK_EQ (
              c.call ("GET", tags.bucket, tags.prefix + removed).status, 404);
          LB_CHECK_EQ (
              c.call ("GET", store.bucket, store.prefix + removed).status,
              404);
          LB_CHECK (!st->head (removed).ok ());
        });

  // Without legacy_tags such tags stay unread and untouched, and opening
  // the store warns about them.
  lbtest::add (
      "s3.legacy_tags_off",
      []
        {
          auto cfg = fresh_config ();
          const auto store = lbs3::parse_location (cfg.store);
          const auto tags = lbs3::parse_location (cfg.meta);
          cleaner c;
          const std::string id = liteblob::new_id ();
          LB_REQUIRE_EQ (c.put (store.bucket, store.prefix + id, "old").status,
                         200);
          LB_REQUIRE_EQ (
              c.put (tags.bucket, tags.prefix + id, "[tags]\nuser=u\n").status,
              200);
          auto warnings = std::make_shared<std::vector<std::string>> ();
          cfg.log
              = [warnings] (liteblob::log_level level, std::string_view line)
            {
              if (level == liteblob::log_level::warn)
                {
                  warnings->emplace_back (line);
                }
            };
          cfg.adopt = true; // Written without store marks.
          auto st = open_store (cfg);
          bool warned = false;
          for (const auto &w : *warnings)
            {
              warned = warned || w.find ("legacy_tags=yes") != w.npos;
            }
          LB_CHECK (warned);
          auto info = st->head (id);
          LB_REQUIRE (info.ok ());
          LB_CHECK (info->tags.empty ());
          LB_REQUIRE (st->update_tags (id, { { "event", "e1" } }).ok ());
          LB_CHECK_EQ (c.call ("GET", tags.bucket, tags.prefix + id).status,
                       200);
        });

  // Another server changes the object between this one's look at it and its
  // write: the change starts over instead of undoing the other one. The
  // precondition runs right in between.
  lbtest::add (
      "s3.other_server_in_between",
      []
        {
          auto cfg = fresh_config ();
          cfg.cache = 0;
          const auto store = lbs3::parse_location (cfg.store);
          const auto tags = lbs3::parse_location (cfg.meta);
          cleaner c;
          auto ignored = std::make_shared<bool> (false);
          cfg.log = [ignored] (liteblob::log_level, std::string_view line)
            { *ignored = *ignored || line.find ("If-Match") != line.npos; };
          auto st = open_store (cfg);
          if (*ignored)
            {
              return; // Nothing notices the other server then.
            }
          const std::string id = liteblob::new_id ();
          const std::string key = tags.prefix + id + ".ini";
          put_object (*st, id, "first");

          int looks = 0;
          const auto interfere = [&] (const auto &)
            {
              if (++looks == 1)
                {
                  // The other server's write: a new body, then metadata.
                  const std::string v = "00000000000000aa";
                  c.put (store.bucket, store.prefix + id + "." + v, "other");
                  c.put (tags.bucket, key,
                         "[meta]\nformat=1\nsize=5\nversion=" + v
                             + "\nbody=" + v + "\n[tags]\nby=other\n");
                }
              return liteblob::result<void> ();
            };
          auto info = st->update_tags (id, { { "mine", "1" } }, {}, interfere);
          LB_REQUIRE (info.ok ());
          LB_CHECK_EQ (looks, 2);
          LB_CHECK_EQ (info->tags.size (), 2u);
          LB_CHECK_EQ (read_object (*st, id), "other");

          looks = 0;
          liteblob::write_options o;
          o.check = interfere;
          put_object (*st, id, "last", o);
          LB_CHECK_EQ (looks, 2);
          LB_CHECK_EQ (read_object (*st, id), "last");
          LB_CHECK_EQ (c.call ("GET", store.bucket,
                               store.prefix + id + ".00000000000000aa")
                           .status,
                       404);
        });

  // The same while this one deletes: the other server's object stays.
  lbtest::add (
      "s3.other_server_while_deleting",
      []
        {
          auto cfg = fresh_config ();
          const auto store = lbs3::parse_location (cfg.store);
          const auto tags = lbs3::parse_location (cfg.meta);
          cleaner c;
          auto ignored = std::make_shared<bool> (false);
          cfg.log = [ignored] (liteblob::log_level, std::string_view line)
            { *ignored = *ignored || line.find ("If-Match") != line.npos; };
          auto st = open_store (cfg);
          if (*ignored)
            {
              return; // Nothing notices the other server then.
            }
          const std::string id = liteblob::new_id ();
          put_object (*st, id, "first");
          // Cached here, and replaced there.
          LB_CHECK_EQ (read_object (*st, id), "first");
          const std::string version = st->head (id)->version;
          const auto removed = st->remove (
              id,
              [&] (const liteblob::result<liteblob::object_info> &now)
                  -> liteblob::result<void>
                {
                  if (!now || now->version != version)
                    {
                      return liteblob::fail (liteblob::errc::precondition,
                                             "changed");
                    }
                  const std::string v = "00000000000000ab";
                  c.put (store.bucket, store.prefix + id + "." + v, "other");
                  c.put (tags.bucket, tags.prefix + id + ".ini",
                         "[meta]\nformat=1\nsize=5\nversion=" + v
                             + "\nbody=" + v + "\n[tags]\nby=other\n");
                  return {};
                });
          LB_CHECK_EQ (removed.code (), liteblob::errc::precondition);
          LB_CHECK_EQ (read_object (*st, id), "other");
          LB_CHECK (st->remove (id).ok ());
        });

  // A store with tags only in the current layout opens without the warning.
  lbtest::add (
      "s3.no_legacy_warning",
      []
        {
          auto cfg = fresh_config ();
          {
            auto st = open_store (cfg);
            liteblob::write_options o;
            o.tags = { { "kind", "test" } };
            put_object (*st, liteblob::new_id (), "x", o);
          }
          auto warned = std::make_shared<bool> (false);
          cfg.log = [warned] (liteblob::log_level, std::string_view line)
            { *warned = *warned || line.find ("legacy_tags") != line.npos; };
          open_store (cfg);
          LB_CHECK (!*warned);
        });

  // A second store on the same prefixes sees the objects of the first.
  lbtest::add ("s3.reopen",
               []
                 {
                   auto cfg = fresh_config ();
                   const std::string id = liteblob::new_id ();
                   {
                     auto st = open_store (cfg);
                     liteblob::write_options o;
                     o.tags = { { "kind", "test" } };
                     o.content_type = "text/plain";
                     put_object (*st, id, "persisted", o);
                   }
                   auto st = open_store (cfg);
                   LB_CHECK_EQ (read_object (*st, id), "persisted");
                   auto info = st->head (id);
                   LB_REQUIRE (info.ok ());
                   LB_CHECK_EQ (info->content_type, "text/plain");
                   LB_CHECK_EQ (info->tags.at ("kind"), "test");
                 });
}

} // namespace

int
main (int argc, char **argv)
{
  const std::string store = env ("S3_TEST_STORE");
  if (!store.empty ())
    {
      g_store = lbs3::parse_location (store);
      g_meta = lbs3::parse_location (env ("S3_TEST_META", store.c_str ()));
      if (g_meta.bucket == g_store.bucket && g_meta.prefix == g_store.prefix)
        {
          g_meta.prefix += "tags-";
        }
      std::mt19937_64 rng (std::random_device{}());
      g_run = std::to_string (rng () % 1000000000);
      add_server_tests ();
    }
  else
    {
      lbtest::print (
          stdout, "S3_TEST_STORE is not set: only the offline tests run.\n");
    }
  const int status = lbtest::run (argc, argv);
  if (!store.empty ())
    {
      remove_prefixes ();
    }
  return status;
}
