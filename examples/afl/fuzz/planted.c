#include "../shop.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  volatile uint8_t field = shop_first_field(data, size);
  (void)field;
  return 0;
}
