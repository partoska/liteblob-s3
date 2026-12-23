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

#ifndef LB_S3_S3_HPP_
#define LB_S3_S3_HPP_

// Helpers of the backend without network, for tests.

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Includes
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Declarations
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

namespace lbs3
{

// True for a lowercase UUID.
bool is_uuid (std::string_view id);

// A bucket and a key prefix ("" or ending with '/').
struct location
{
  std::string bucket;
  std::string prefix;
};

// Reads "<bucket>[/<prefix>]"; throws std::runtime_error when it is not.
location parse_location (std::string_view text);

// A server: "https://" or "http://", host[:port] (default port left out)
// and an optional base path.
struct endpoint
{
  std::string scheme;
  std::string authority;
  std::string base_path;
};

// Reads an endpoint URL; throws std::runtime_error when it is not one.
endpoint parse_endpoint (std::string url);

// Where a request goes.
struct target
{
  std::string url;  // Without query.
  std::string host; // The Host header.
  std::string path; // Encoded path, as signed.
};

// The target of key in bucket, path-style or virtual-hosted.
target resolve (const endpoint &ep, bool virtual_host,
                const std::string &bucket, std::string_view key);

// Seconds since the epoch of "2026-12-20T23:34:53.000Z"; -1 when not one.
std::int64_t parse_iso8601 (std::string_view s);

// "8M" and the like (K, M, G, binary); 0 when not a size.
std::uint64_t parse_size (const std::string &text);

// A page of ListObjectsV2. Only the last page has no continuation token.
struct listing
{
  struct item
  {
    std::string key;
    std::int64_t mtime_ms = 0;
  };
  std::vector<item> items;
  std::string next;
};

// An unreadable page must not pass for an empty one.
std::optional<listing> parse_listing (std::string_view doc,
                                      std::string_view prefix);

// Whether the whole answer confirms that the multipart upload succeeded.
bool upload_complete (std::string_view doc);

} // namespace lbs3

#endif
