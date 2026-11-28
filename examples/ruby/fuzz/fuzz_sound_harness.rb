require 'ruzzy'
require_relative '../lib/shop'

test_one_input = lambda do |data|
  # A promise, not just "did not crash": decoding what was encoded gives the original back.
  raise 'the round trip changed the bytes' unless Shop.decode(Shop.encode(data)) == data

  0
end

Ruzzy.fuzz(test_one_input)
