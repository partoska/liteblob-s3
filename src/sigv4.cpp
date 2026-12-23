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

#include "sigv4.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Definitions - Private
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

namespace
{

constexpr std::uint32_t K[64]
    = { 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };

constexpr std::uint32_t
rotr (std::uint32_t x, int n)
{
  return (x >> n) | (x << (32 - n));
}

std::string
digest_string (const lbs3::sha256::digest &d)
{
  return std::string (reinterpret_cast<const char *> (d.data ()), d.size ());
}

std::string
lower (std::string s)
{
  std::transform (s.begin (), s.end (), s.begin (), [] (unsigned char c)
                    { return static_cast<char> (std::tolower (c)); });
  return s;
}

// Trims a header value and folds runs of spaces, as SigV4 wants.
std::string
fold_spaces (std::string_view v)
{
  std::string out;
  bool space = false;
  for (char c : v)
    {
      if (c == ' ' || c == '\t')
        {
          space = !out.empty ();
          continue;
        }
      if (space)
        {
          out += ' ';
          space = false;
        }
      out += c;
    }
  return out;
}

} // namespace

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Definitions
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

namespace lbs3
{

sha256::sha256 ()
    : _h{ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
          0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 }
{
}

void
sha256::block (const std::uint8_t *p)
{
  std::uint32_t w[64];
  for (int i = 0; i < 16; ++i)
    {
      w[i] = (std::uint32_t (p[4 * i]) << 24)
             | (std::uint32_t (p[4 * i + 1]) << 16)
             | (std::uint32_t (p[4 * i + 2]) << 8)
             | std::uint32_t (p[4 * i + 3]);
    }
  for (int i = 16; i < 64; ++i)
    {
      const std::uint32_t s0
          = rotr (w[i - 15], 7) ^ rotr (w[i - 15], 18) ^ (w[i - 15] >> 3);
      const std::uint32_t s1
          = rotr (w[i - 2], 17) ^ rotr (w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
  std::uint32_t a = _h[0], b = _h[1], c = _h[2], d = _h[3], e = _h[4],
                f = _h[5], g = _h[6], h = _h[7];
  for (int i = 0; i < 64; ++i)
    {
      const std::uint32_t t1 = h + (rotr (e, 6) ^ rotr (e, 11) ^ rotr (e, 25))
                               + ((e & f) ^ (~e & g)) + K[i] + w[i];
      const std::uint32_t t2 = (rotr (a, 2) ^ rotr (a, 13) ^ rotr (a, 22))
                               + ((a & b) ^ (a & c) ^ (b & c));
      h = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
  _h[0] += a;
  _h[1] += b;
  _h[2] += c;
  _h[3] += d;
  _h[4] += e;
  _h[5] += f;
  _h[6] += g;
  _h[7] += h;
}

void
sha256::update (std::string_view data)
{
  const auto *p = reinterpret_cast<const std::uint8_t *> (data.data ());
  std::size_t n = data.size ();
  _length += n;
  if (_used > 0)
    {
      const std::size_t take = std::min (n, _buffer.size () - _used);
      std::memcpy (_buffer.data () + _used, p, take);
      _used += take;
      p += take;
      n -= take;
      if (_used < _buffer.size ())
        {
          return;
        }
      block (_buffer.data ());
      _used = 0;
    }
  for (; n >= 64; p += 64, n -= 64)
    {
      block (p);
    }
  std::memcpy (_buffer.data (), p, n);
  _used = n;
}

sha256::digest
sha256::finish ()
{
  const std::uint64_t bits = _length * 8;
  _buffer[_used++] = 0x80;
  if (_used > 56)
    {
      std::fill (_buffer.begin () + static_cast<std::ptrdiff_t> (_used),
                 _buffer.end (), 0);
      block (_buffer.data ());
      _used = 0;
    }
  std::fill (_buffer.begin () + static_cast<std::ptrdiff_t> (_used),
             _buffer.begin () + 56, 0);
  for (int i = 0; i < 8; ++i)
    {
      _buffer[56 + i] = static_cast<std::uint8_t> (bits >> (56 - 8 * i));
    }
  block (_buffer.data ());
  digest out;
  for (int i = 0; i < 8; ++i)
    {
      out[4 * i] = static_cast<std::uint8_t> (_h[i] >> 24);
      out[4 * i + 1] = static_cast<std::uint8_t> (_h[i] >> 16);
      out[4 * i + 2] = static_cast<std::uint8_t> (_h[i] >> 8);
      out[4 * i + 3] = static_cast<std::uint8_t> (_h[i]);
    }
  return out;
}

std::string
sha256::hex (std::string_view data)
{
  sha256 h;
  h.update (data);
  const digest d = h.finish ();
  return to_hex (d.data (), d.size ());
}

sha256::digest
hmac_sha256 (std::string_view key, std::string_view message)
{
  std::array<std::uint8_t, 64> k{};
  if (key.size () > k.size ())
    {
      sha256 h;
      h.update (key);
      const auto d = h.finish ();
      std::copy (d.begin (), d.end (), k.begin ());
    }
  else
    {
      std::memcpy (k.data (), key.data (), key.size ());
    }
  std::array<std::uint8_t, 64> pad;
  for (std::size_t i = 0; i < pad.size (); ++i)
    {
      pad[i] = k[i] ^ 0x36;
    }
  sha256 inner;
  inner.update (std::string_view (reinterpret_cast<const char *> (pad.data ()),
                                  pad.size ()));
  inner.update (message);
  const auto inner_digest = inner.finish ();
  for (std::size_t i = 0; i < pad.size (); ++i)
    {
      pad[i] = k[i] ^ 0x5c;
    }
  sha256 outer;
  outer.update (std::string_view (reinterpret_cast<const char *> (pad.data ()),
                                  pad.size ()));
  outer.update (digest_string (inner_digest));
  return outer.finish ();
}

std::string
to_hex (const std::uint8_t *data, std::size_t size)
{
  static constexpr char HEX[] = "0123456789abcdef";
  std::string out;
  out.reserve (size * 2);
  for (std::size_t i = 0; i < size; ++i)
    {
      out += HEX[data[i] >> 4];
      out += HEX[data[i] & 0x0f];
    }
  return out;
}

std::string
uri_encode (std::string_view s, bool keep_slash)
{
  static constexpr char HEX[] = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : s)
    {
      if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
          || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'
          || c == '~' || (keep_slash && c == '/'))
        {
          out += static_cast<char> (c);
        }
      else
        {
          out += '%';
          out += HEX[c >> 4];
          out += HEX[c & 0x0f];
        }
    }
  return out;
}

std::string
canonical_query (const query_list &query)
{
  std::vector<std::pair<std::string, std::string>> encoded;
  for (const auto &[name, value] : query)
    {
      encoded.emplace_back (uri_encode (name, false),
                            uri_encode (value, false));
    }
  std::sort (encoded.begin (), encoded.end ());
  std::string out;
  for (const auto &[name, value] : encoded)
    {
      out += (out.empty () ? "" : "&") + name + "=" + value;
    }
  return out;
}

std::string
amz_date (std::time_t t)
{
  std::tm tm{};
#ifdef _WIN32
  gmtime_s (&tm, &t);
#else
  gmtime_r (&t, &tm);
#endif
  char buffer[17];
  std::strftime (buffer, sizeof buffer, "%Y%m%dT%H%M%SZ", &tm);
  return buffer;
}

std::vector<std::string>
sign (const credentials &creds, const std::string &region, const signable &req,
      std::time_t now)
{
  const std::string date_time = amz_date (now);
  const std::string date = date_time.substr (0, 8);

  std::vector<std::pair<std::string, std::string>> headers;
  headers.emplace_back ("host", req.host);
  headers.emplace_back ("x-amz-content-sha256", req.payload_hash);
  headers.emplace_back ("x-amz-date", date_time);
  if (!creds.session_token.empty ())
    {
      headers.emplace_back ("x-amz-security-token", creds.session_token);
    }
  for (const auto &[name, value] : req.headers)
    {
      headers.emplace_back (lower (name), fold_spaces (value));
    }
  std::sort (headers.begin (), headers.end ());

  std::string canonical_headers;
  std::string signed_headers;
  for (const auto &[name, value] : headers)
    {
      canonical_headers += name + ":" + value + "\n";
      signed_headers += (signed_headers.empty () ? "" : ";") + name;
    }
  const std::string canonical_request
      = req.method + "\n" + req.path + "\n" + canonical_query (req.query)
        + "\n" + canonical_headers + "\n" + signed_headers + "\n"
        + req.payload_hash;
  const std::string scope = date + "/" + region + "/s3/aws4_request";
  const std::string string_to_sign = "AWS4-HMAC-SHA256\n" + date_time + "\n"
                                     + scope + "\n"
                                     + sha256::hex (canonical_request);

  auto key = hmac_sha256 ("AWS4" + creds.secret_key, date);
  key = hmac_sha256 (digest_string (key), region);
  key = hmac_sha256 (digest_string (key), "s3");
  key = hmac_sha256 (digest_string (key), "aws4_request");
  const auto signature = hmac_sha256 (digest_string (key), string_to_sign);

  std::vector<std::string> out;
  out.push_back (
      "Authorization: AWS4-HMAC-SHA256 Credential=" + creds.access_key + "/"
      + scope + ", SignedHeaders=" + signed_headers
      + ", Signature=" + to_hex (signature.data (), signature.size ()));
  out.push_back ("x-amz-date: " + date_time);
  out.push_back ("x-amz-content-sha256: " + req.payload_hash);
  if (!creds.session_token.empty ())
    {
      out.push_back ("x-amz-security-token: " + creds.session_token);
    }
  return out;
}

} // namespace lbs3
