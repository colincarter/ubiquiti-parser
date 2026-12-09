#include "io.hpp"

#include <stdio.h>

namespace ubiquiti::io {

namespace {

FILE* file(Stream stream) {
    return stream == Stream::out ? stdout : stderr;
}

} // namespace

bool write(Stream stream, View<char> text) {
    if (text.empty()) {
        return true;
    }
    // fwrite reads exactly text.size() bytes from the view's own storage.
#pragma clang unsafe_buffer_usage begin
    const size_t written = fwrite(text.data(), 1, text.size(), file(stream));
#pragma clang unsafe_buffer_usage end
    return written == text.size();
}

bool write_line(Stream stream, View<char> text) {
    return write(stream, text) && write(stream, literal("\n"));
}

bool flush(Stream stream) {
    return fflush(file(stream)) == 0;
}

} // namespace ubiquiti::io
