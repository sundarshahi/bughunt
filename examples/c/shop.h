/* A tiny codec to fuzz: bytes to hex and back. */
#ifndef SHOP_H
#define SHOP_H
#include <stddef.h>
#include <stdint.h>

static inline void shop_encode(const uint8_t *data, size_t size, char *out) {
  static const char digits[] = "0123456789abcdef";
  for (size_t i = 0; i < size; i++) {
    out[2 * i] = digits[data[i] >> 4];
    out[2 * i + 1] = digits[data[i] & 15];
  }
}

static inline int shop_nibble(char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }

static inline void shop_decode(const char *text, size_t size, uint8_t *out) {
  for (size_t i = 0; i < size; i++) {
    out[i] = (uint8_t)(shop_nibble(text[2 * i]) << 4 | shop_nibble(text[2 * i + 1]));
  }
}

/* The planted bug: a length is trusted without being checked. */
static inline uint8_t shop_first_field(const uint8_t *data, size_t size) {
  if (size >= 2 && data[0] == '!') {
    return data[2 + data[1]];
  }
  return 0;
}
#endif
