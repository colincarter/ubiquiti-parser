// Bounds-checked building blocks, written without the standard C++ library.
//
// The build makes raw pointer indexing and arithmetic an error
// (-Wunsafe-buffer-usage). The few places that need it are in this file,
// inside `unsafe_buffer_usage` regions, and each one checks its bounds
// first. Anything out of bounds stops the program immediately instead of
// reading or writing the wrong memory.
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace ubiquiti {

// Called when a bounds check fails, which means a bug in the program,
// never bad input: parsers report bad input as a Status instead.
[[noreturn]] inline void bounds_failure() {
    __builtin_trap();
}

// A read-only, bounds-checked view of elements stored elsewhere, like
// std::span. A View never owns its elements: the array it points into must
// outlive it.
template <typename T>
class View {
public:
    constexpr View() = default;

    // A view of a whole array; the size comes from the array's type.
    template <size_t N>
    constexpr View(const T (&array)[N]) : data_(array), size_(N) {}

    // A view of size elements at data. Unchecked: the caller must
    // guarantee they exist, so the build only allows it in audited code.
    [[clang::unsafe_buffer_usage]] constexpr View(const T* data, size_t size)
        : data_(data), size_(size) {}

    constexpr size_t size() const { return size_; }
    constexpr bool empty() const { return size_ == 0; }

    // Element i. Stops the program if i is out of range.
    constexpr const T& operator[](size_t i) const;

    // The first n elements. Stops the program if n > size().
    constexpr View first(size_t n) const;

    // Everything after the first n elements. Stops the program if n > size().
    constexpr View drop(size_t n) const;

    // The raw pointer, for passing to C functions in audited code.
    [[clang::unsafe_buffer_usage]] constexpr const T* data() const { return data_; }

private:
    const T* data_ = nullptr;
    size_t size_ = 0;
};

// A view of a string literal, without its terminating NUL.
template <size_t N>
constexpr View<char> literal(const char (&text)[N]) {
    return View<char>(text).first(N - 1);
}

template <typename T>
constexpr bool operator==(View<T> a, View<T> b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (!(a[i] == b[i])) {
            return false;
        }
    }
    return true;
}

// Up to N elements stored inline, like a std::vector that never allocates.
// Adding past N fails and returns false instead of growing.
template <typename T, size_t N>
class FixedVector {
public:
    static constexpr size_t max_size = N;

    constexpr size_t size() const { return size_; }
    constexpr bool empty() const { return size_ == 0; }
    constexpr bool full() const { return size_ == N; }
    constexpr void clear() { size_ = 0; }

    // Element i. Stops the program if i is out of range.
    constexpr const T& operator[](size_t i) const;
    constexpr T& operator[](size_t i);

    // Adds value at the end. Returns false, changing nothing, if full.
    [[nodiscard]] constexpr bool push_back(const T& value) {
        if (full()) {
            return false;
        }
        size_ += 1;
        (*this)[size_ - 1] = value;
        return true;
    }

    // Adds all of values at the end. Returns false, changing nothing, if
    // they don't fit.
    [[nodiscard]] constexpr bool append(View<T> values) {
        if (values.size() > N - size_) {
            return false;
        }
        for (size_t i = 0; i < values.size(); ++i) {
            size_ += 1;
            (*this)[size_ - 1] = values[i];
        }
        return true;
    }

    constexpr bool contains(const T& value) const {
        for (size_t i = 0; i < size_; ++i) {
            if ((*this)[i] == value) {
                return true;
            }
        }
        return false;
    }

    // A view of the elements currently stored. Valid until this vector is
    // changed or destroyed.
    constexpr View<T> view() const;

private:
    T items_[N] = {};
    size_t size_ = 0;
};

// The only unchecked memory access in the parser. Each function checks its
// bounds before touching the pointer or array.
#pragma clang unsafe_buffer_usage begin

template <typename T>
constexpr const T& View<T>::operator[](size_t i) const {
    if (i >= size_) {
        bounds_failure();
    }
    return data_[i];
}

template <typename T>
constexpr View<T> View<T>::first(size_t n) const {
    if (n > size_) {
        bounds_failure();
    }
    return View(data_, n);
}

template <typename T>
constexpr View<T> View<T>::drop(size_t n) const {
    if (n > size_) {
        bounds_failure();
    }
    return View(data_ + n, size_ - n);
}

template <typename T, size_t N>
constexpr const T& FixedVector<T, N>::operator[](size_t i) const {
    if (i >= size_) {
        bounds_failure();
    }
    return items_[i];
}

template <typename T, size_t N>
constexpr T& FixedVector<T, N>::operator[](size_t i) {
    if (i >= size_) {
        bounds_failure();
    }
    return items_[i];
}

template <typename T, size_t N>
constexpr View<T> FixedVector<T, N>::view() const {
    return View<T>(items_, size_); // size_ <= N always holds
}

#pragma clang unsafe_buffer_usage end

} // namespace ubiquiti
