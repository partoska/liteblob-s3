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

#include "xml.hpp"

#include <charconv>
#include <cstdint>
#include <vector>

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Definitions - Private
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

namespace
{

void
append_utf8 (std::string &out, std::uint32_t cp)
{
  if (cp < 0x80)
    {
      out += static_cast<char> (cp);
    }
  else if (cp < 0x800)
    {
      out += static_cast<char> (0xc0 | (cp >> 6));
      out += static_cast<char> (0x80 | (cp & 0x3f));
    }
  else if (cp < 0x10000)
    {
      out += static_cast<char> (0xe0 | (cp >> 12));
      out += static_cast<char> (0x80 | ((cp >> 6) & 0x3f));
      out += static_cast<char> (0x80 | (cp & 0x3f));
    }
  else if (cp < 0x110000)
    {
      out += static_cast<char> (0xf0 | (cp >> 18));
      out += static_cast<char> (0x80 | ((cp >> 12) & 0x3f));
      out += static_cast<char> (0x80 | ((cp >> 6) & 0x3f));
      out += static_cast<char> (0x80 | (cp & 0x3f));
    }
}

// The local name of an element: "s3:Key" gives "Key".
std::string_view
local_name (std::string_view tag)
{
  const std::size_t colon = tag.find (':');
  return colon == std::string_view::npos ? tag : tag.substr (colon + 1);
}

} // namespace

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 * Definitions
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

namespace lbs3
{

std::string
xml_decode (std::string_view s)
{
  std::string out;
  out.reserve (s.size ());
  for (std::size_t i = 0; i < s.size (); ++i)
    {
      if (s[i] != '&')
        {
          out += s[i];
          continue;
        }
      const std::size_t semi = s.find (';', i);
      if (semi == std::string_view::npos || semi - i > 12)
        {
          out += s[i];
          continue;
        }
      const std::string_view name = s.substr (i + 1, semi - i - 1);
      if (name == "lt")
        {
          out += '<';
        }
      else if (name == "gt")
        {
          out += '>';
        }
      else if (name == "amp")
        {
          out += '&';
        }
      else if (name == "quot")
        {
          out += '"';
        }
      else if (name == "apos")
        {
          out += '\'';
        }
      else if (name.size () > 1 && name[0] == '#')
        {
          const bool hex = name[1] == 'x' || name[1] == 'X';
          const std::string_view digits = name.substr (hex ? 2 : 1);
          std::uint32_t cp = 0;
          const auto r = std::from_chars (digits.data (),
                                          digits.data () + digits.size (), cp,
                                          hex ? 16 : 10);
          if (r.ec != std::errc () || r.ptr != digits.data () + digits.size ())
            {
              out.append (s.substr (i, semi - i + 1));
            }
          else
            {
              append_utf8 (out, cp);
            }
        }
      else
        {
          out.append (s.substr (i, semi - i + 1));
        }
      i = semi;
    }
  return out;
}

bool
xml_walk (std::string_view doc,
          const std::function<bool (const std::string &path,
                                    const std::string &text)> &fn)
{
  struct element
  {
    std::string_view name; // The closing tag must match the prefix too.
    std::size_t parent;
  };
  std::vector<element> open;
  bool root = false;
  std::string path;
  std::string text;
  std::size_t i = doc.starts_with ("\xef\xbb\xbf") ? 3 : 0;
  while (i < doc.size ())
    {
      if (doc[i] != '<')
        {
          const std::size_t next = doc.find ('<', i);
          const std::size_t end
              = next == std::string_view::npos ? doc.size () : next;
          if (!open.empty ())
            {
              text += xml_decode (doc.substr (i, end - i));
            }
          else if (doc.substr (i, end - i).find_first_not_of (" \t\r\n")
                   != std::string_view::npos)
            {
              return false;
            }
          i = end;
          continue;
        }
      const std::string_view rest = doc.substr (i);
      if (rest.starts_with ("<!--"))
        {
          const std::size_t end = doc.find ("-->", i + 4);
          if (end == std::string_view::npos)
            {
              return false;
            }
          i = end + 3;
          continue;
        }
      if (rest.starts_with ("<![CDATA["))
        {
          const std::size_t end = doc.find ("]]>", i + 9);
          if (open.empty () || end == std::string_view::npos)
            {
              return false;
            }
          text.append (doc.substr (i + 9, end - i - 9));
          i = end + 3;
          continue;
        }
      if (rest.starts_with ("<!"))
        {
          return false; // DOCTYPE and other declarations.
        }
      const std::size_t close = doc.find ('>', i);
      if (close == std::string_view::npos)
        {
          return false;
        }
      std::string_view tag = doc.substr (i + 1, close - i - 1);
      i = close + 1;
      if (tag.starts_with ("?"))
        {
          if (!tag.ends_with ("?"))
            {
              return false;
            }
          continue;
        }
      if (tag.starts_with ("/"))
        {
          tag.remove_prefix (1);
          tag = tag.substr (0, tag.find_last_not_of (" \t\r\n") + 1);
          if (open.empty () || tag != open.back ().name)
            {
              return false;
            }
        }
      else
        {
          if (open.empty ())
            {
              if (root)
                {
                  return false; // A second document element.
                }
              root = true;
            }
          const auto full = tag.substr (0, tag.find_first_of (" \t\r\n/"));
          const auto name = local_name (full);
          if (name.empty () || tag.find ('<') != std::string_view::npos)
            {
              return false;
            }
          text.clear ();
          open.push_back ({ full, path.size () });
          if (!path.empty ())
            {
              path += '/';
            }
          path += name;
          if (!tag.ends_with ("/"))
            {
              continue;
            }
        }
      if (!fn (path, text))
        {
          return true;
        }
      text.clear ();
      path.resize (open.back ().parent);
      open.pop_back ();
    }
  return root && open.empty ();
}

std::string
xml_text (std::string_view doc, std::string_view path)
{
  std::string found;
  xml_walk (doc,
            [&] (const std::string &p, const std::string &text)
              {
                if (p == path)
                  {
                    found = text;
                    return false;
                  }
                return true;
              });
  return found;
}

} // namespace lbs3
