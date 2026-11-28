// A tiny codec to fuzz: bytes to hex and back.
exports.encode = (data) => data.toString("hex");
exports.decode = (text) => Buffer.from(text, "hex");

// The planted bug: a 4-byte length is read without checking there are 4 bytes.
exports.firstField = (data) => (data.length >= 2 && data[0] === 0x21 ? data.readUInt32LE(2) : 0);
