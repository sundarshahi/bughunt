public class PlantedFuzzer {
  /** The planted bug: a length is trusted without being checked. */
  static byte firstField(byte[] data) {
    if (data.length >= 2 && data[0] == '!') {
      return data[2 + (data[1] & 0xff)];
    }
    return 0;
  }

  public static void fuzzerTestOneInput(byte[] input) {
    firstField(input);
  }
}
