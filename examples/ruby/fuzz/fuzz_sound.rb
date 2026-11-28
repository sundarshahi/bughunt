# Pure Ruby is fuzzed through a tracer like this one, which names the harness. This is the file to run.
require 'ruzzy'

Ruzzy.trace('fuzz_sound_harness.rb')
