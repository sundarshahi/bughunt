require 'ruzzy'
require_relative '../lib/shop'

test_one_input = lambda do |data|
  Shop.first_field(data)
  0
end

Ruzzy.fuzz(test_one_input)
