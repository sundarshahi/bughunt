import java.util.Arrays;
import java.util.HexFormat;

public class SoundFuzzer {
  public static void fuzzerTestOneInput(byte[] input) {
    // A promise, not just "did not crash": decoding what was encoded gives the original back.
    byte[] back = HexFormat.of().parseHex(HexFormat.of().formatHex(input));
    if (!Arrays.equals(back, input)) {
      throw new IllegalStateException("the round trip changed the bytes");
    }
  }
}
