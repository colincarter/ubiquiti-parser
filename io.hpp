// Output without the standard C++ library, through bounds-checked views.
#pragma once

#include "safe.hpp"

namespace ubiquiti::io {

enum class Stream : uint8_t {
    out,
    err,
};

// Each returns false if the write fails.
[[nodiscard]] bool write(Stream stream, View<char> text);
[[nodiscard]] bool write_line(Stream stream, View<char> text);
[[nodiscard]] bool flush(Stream stream);

} // namespace ubiquiti::io
