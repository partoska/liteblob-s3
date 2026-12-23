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

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Includes
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <utility>

#include "s3.hpp"
#include "sigv4.hpp"
#include "xml.hpp"

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Definitions
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

namespace lbs3
{

bool
is_uuid (std::string_view id)
{
  if (id.size () != 36)
    {
      return false;
    }
  for (std::size_t i = 0; i < id.size (); ++i)
    {
      const char c = id[i];
      if (i == 8 || i == 13 || i == 18 || i == 23)
        {
          if (c != '-')
            {
              return false;
            }
        }
      else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
        {
          return false;
        }
    }
  return true;
}

location
parse_location (std::string_view text)
{
  location loc;
  const std::size_t slash = text.find ('/');
  loc.bucket = std::string (text.substr (0, slash));
  if (slash != std::string_view::npos)
    {
      loc.prefix = std::string (text.substr (slash + 1));
    }
  const bool bucket_ok
      = !loc.bucket.empty () && loc.bucket.size () <= 255
        && std::all_of (loc.bucket.begin (), loc.bucket.end (),
                        [] (unsigned char c)
                          {
                            return std::isalnum (c) || c == '-' || c == '.'
                                   || c == '_';
                          });
  if (!bucket_ok)
    {
      throw std::runtime_error ("'" + std::string (text)
                                + "' is not <bucket>[/<prefix>]");
    }
  if (!loc.prefix.empty () && loc.prefix.back () != '/')
    {
      loc.prefix += '/';
    }
  if (loc.prefix.starts_with ("/")
      || loc.prefix.find ("//") != std::string::npos)
    {
      throw std::runtime_error ("'" + std::string (text)
                                + "' has an empty path segment");
    }
  return loc;
}

endpoint
parse_endpoint (std::string url)
{
  while (!url.empty () && url.back () == '/')
    {
      url.pop_back ();
    }
  endpoint ep;
  std::string lower = url.substr (0, 8);
  std::transform (lower.begin (), lower.end (), lower.begin (),
                  [] (unsigned char c)
                    { return static_cast<char> (std::tolower (c)); });
  const std::size_t start = lower.starts_with ("https://")  ? 8
                            : lower.starts_with ("http://") ? 7
                                                            : 0;
  const std::size_t host_end = url.find ('/', start);
  ep.scheme = url.substr (0, start);
  ep.authority = url.substr (start, host_end - start);
  ep.base_path = host_end == std::string::npos ? "" : url.substr (host_end);
  if (start == 0 || ep.authority.empty ()
      || ep.authority.find ('@') != std::string::npos
      || url.find_first_of ("?# ") != std::string::npos)
    {
      throw std::runtime_error (
          "endpoint must be an http:// or https:// address without "
          "credentials, query or fragment");
    }
  // Default ports are left out of the Host header, as curl does.
  if ((start == 8 && ep.authority.ends_with (":443"))
      || (start == 7 && ep.authority.ends_with (":80")))
    {
      ep.authority.resize (ep.authority.rfind (':'));
    }
  return ep;
}

target
resolve (const endpoint &ep, bool virtual_host, const std::string &bucket,
         std::string_view key)
{
  target t;
  if (virtual_host)
    {
      t.host = bucket + "." + ep.authority;
      t.path = ep.base_path + "/" + uri_encode (key, true);
    }
  else
    {
      t.host = ep.authority;
      t.path = ep.base_path + "/" + uri_encode (bucket, false) + "/"
               + uri_encode (key, true);
    }
  t.url = ep.scheme + t.host + t.path;
  return t;
}

std::int64_t
parse_iso8601 (std::string_view s)
{
  // 2026-12-20T23:34:53.000Z
  if (s.size () < 19 || s[4] != '-' || s[7] != '-' || s[10] != 'T')
    {
      return -1;
    }
  auto num = [&] (std::size_t pos, std::size_t len)
    {
      int v = 0;
      for (std::size_t i = pos; i < pos + len; ++i)
        {
          if (s[i] < '0' || s[i] > '9')
            {
              return -1;
            }
          v = v * 10 + (s[i] - '0');
        }
      return v;
    };
  const int y = num (0, 4), mo = num (5, 2), d = num (8, 2), h = num (11, 2),
            mi = num (14, 2), se = num (17, 2);
  if (y < 1970 || mo < 1 || mo > 12 || d < 1 || d > 31 || h < 0 || mi < 0
      || se < 0)
    {
      return -1;
    }
  // Days since the epoch (civil calendar, proleptic Gregorian).
  const int yy = y - (mo <= 2 ? 1 : 0);
  const int era = yy / 400;
  const int yoe = yy - era * 400;
  const int doy = (153 * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  const std::int64_t days = std::int64_t (era) * 146097 + doe - 719468;
  return days * 86400 + h * 3600 + mi * 60 + se;
}

std::uint64_t
parse_size (const std::string &text)
{
  std::size_t pos = 0;
  std::uint64_t v = 0;
  for (; pos < text.size () && text[pos] >= '0' && text[pos] <= '9'; ++pos)
    {
      v = v * 10 + static_cast<std::uint64_t> (text[pos] - '0');
      if (v > (1ull << 40))
        {
          return 0;
        }
    }
  if (pos == 0)
    {
      return 0;
    }
  const std::string unit = text.substr (pos);
  if (unit.empty ())
    {
      return v;
    }
  if (unit == "K" || unit == "k")
    {
      return v << 10;
    }
  if (unit == "M" || unit == "m")
    {
      return v << 20;
    }
  if (unit == "G" || unit == "g")
    {
      return v << 30;
    }
  return 0;
}

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Definitions - S3 answers
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

std::optional<listing>
parse_listing (std::string_view doc, std::string_view prefix)
{
  listing page;
  listing::item item;
  std::optional<bool> truncated;
  bool complete = false;
  // A bad field stops the walk before the closing ListBucketResult.
  const bool parsed = xml_walk (
      doc,
      [&] (const std::string &path, const std::string &text)
        {
          if (path == "ListBucketResult/Contents/Key")
            {
              if (!item.key.empty () || text.empty ()
                  || !text.starts_with (prefix))
                {
                  return false;
                }
              item.key = text;
            }
          else if (path == "ListBucketResult/Contents/LastModified")
            {
              const std::int64_t t = parse_iso8601 (text);
              item.mtime_ms = t > 0 ? t * 1000 : 0;
            }
          else if (path == "ListBucketResult/Contents")
            {
              if (item.key.empty ())
                {
                  return false;
                }
              page.items.push_back (std::move (item));
              item = {};
            }
          else if (path == "ListBucketResult/NextContinuationToken")
            {
              if (!page.next.empty () || text.empty ())
                {
                  return false;
                }
              page.next = text;
            }
          else if (path == "ListBucketResult/IsTruncated")
            {
              if (truncated || (text != "true" && text != "false"))
                {
                  return false;
                }
              truncated = text == "true";
            }
          else if (path == "ListBucketResult/Error")
            {
              return false;
            }
          else if (path == "ListBucketResult")
            {
              complete = true;
            }
          return true;
        });
  const bool more = !page.next.empty ();
  if (!parsed || !complete || truncated != more)
    {
      return std::nullopt;
    }
  return page;
}

bool
upload_complete (std::string_view doc)
{
  // S3 can send 200 and keep the connection alive with whitespace before
  // it knows the outcome. Wait for the result, including its closing tag.
  bool etag = false;
  bool complete = false;
  const bool parsed = xml_walk (
      doc,
      [&] (const std::string &path, const std::string &text)
        {
          if (path == "CompleteMultipartUploadResult/ETag")
            {
              if (etag || text.find_first_not_of (" \t\r\n") == text.npos)
                {
                  return false;
                }
              etag = true;
            }
          else if (path == "CompleteMultipartUploadResult/Error")
            {
              return false;
            }
          else if (path == "CompleteMultipartUploadResult")
            {
              complete = true;
            }
          return true;
        });
  return parsed && complete && etag;
}

} // namespace lbs3
