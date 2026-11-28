// A C++ target: the planted bug reads past the end of the input, and the sanitizer catches it.
#include "shop.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  volatile uint8_t field = shop_first_field(data, size);
  (void)field;
  return 0;
}
