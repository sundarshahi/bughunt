const shop = require("../shop");

module.exports.fuzz = function (data) {
	// A promise, not just "did not crash": decoding what was encoded gives the original back.
	if (!shop.decode(shop.encode(data)).equals(data)) {
		throw new Error("the round trip changed the bytes");
	}
};
