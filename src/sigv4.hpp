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

#ifndef LB_S3_SIGV4_HPP_
#define LB_S3_SIGV4_HPP_

// AWS Signature Version 4 for S3, with the SHA-256 and HMAC it needs, so
// the plugin needs no crypto library.

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Includes
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

#include <array>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Declarations
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

namespace lbs3
{

// SHA-256 over data given in pieces.
class sha256
{
public:
  using digest = std::array<std::uint8_t, 32>;

  sha256 ();
  void update (std::string_view data);
  digest finish ();

  // The digest of data, as lowercase hex.
  static std::string hex (std::string_view data);

private:
  void block (const std::uint8_t *p);

  std::array<std::uint32_t, 8> _h;
  std::array<std::uint8_t, 64> _buffer{};
  std::size_t _used = 0;
  std::uint64_t _length = 0;
};

// HMAC-SHA256 of message under key.
sha256::digest hmac_sha256 (std::string_view key, std::string_view message);

// Lowercase hex of bytes.
std::string to_hex (const std::uint8_t *data, std::size_t size);

// Percent-encodes everything but A-Z a-z 0-9 - . _ ~ (and '/' when
// keep_slash), as SigV4 and S3 keys need.
std::string uri_encode (std::string_view s, bool keep_slash);

// Query parameters, not encoded.
using query_list = std::vector<std::pair<std::string, std::string>>;

// The canonical query string: names and values encoded, sorted by name.
// Also what goes into the URL.
std::string canonical_query (const query_list &query);

// Credentials of a request.
struct credentials
{
  std::string access_key;
  std::string secret_key;
  std::string session_token; // Empty unless temporary credentials.
};

// What is signed about a request.
struct signable
{
  std::string method;
  std::string host; // As in the Host header: host[:port].
  std::string path; // Encoded path, e.g. "/bucket/key".
  query_list query; // Not encoded.
  std::vector<std::pair<std::string, std::string>> headers; // More to sign.
  std::string payload_hash; // Hex SHA-256 of the body.
};

// Signs a request at time now (UTC): returns the header lines to send with
// it (Authorization, x-amz-date, x-amz-content-sha256 and, with a session
// token, x-amz-security-token).
std::vector<std::string> sign (const credentials &creds,
                               const std::string &region, const signable &req,
                               std::time_t now);

// "20130524T000000Z" for t.
std::string amz_date (std::time_t t);

} // namespace lbs3

#endif
