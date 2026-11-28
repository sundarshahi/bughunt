#include "../shop.h"
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char *text = malloc(2 * size + 1);
  uint8_t *back = malloc(size + 1);
  shop_encode(data, size, text);
  shop_decode(text, size, back);
  /* A promise, not just "did not crash": decoding what was encoded gives the original back. */
  if (memcmp(back, data, size) != 0) {
    abort();
  }
  free(text);
  free(back);
  return 0;
}
