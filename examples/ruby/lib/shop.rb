# A tiny codec to fuzz: bytes to hex and back.
module Shop
  def self.encode(data) = data.unpack1('H*')
  def self.decode(text) = [text].pack('H*')

  # The planted bug: a length is trusted without being checked.
  def self.first_field(data)
    return 0 unless data.bytesize >= 2 && data.getbyte(0) == 0x21

    data.bytes.fetch(2 + data.getbyte(1))
  end
end
