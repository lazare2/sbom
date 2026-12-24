import { describe, expect, it } from "vitest";
import { problemText, storedText } from "./uploadResult.ts";

const result = (componentCount: number, files: number, missingName = 0, invalid = 0) =>
  ({ componentCount, skippedByReason: { files, missingName, invalid } });

describe("what an upload says it stored", () => {
  it("names ignored files as what they are, and does not warn about them", () => {
    expect(storedText(result(23, 703))).toBe("23 packages stored, 703 files ignored (not packages)");
    expect(storedText(result(1, 1))).toBe("1 package stored, 1 file ignored (not a package)");
    expect(storedText(result(5, 0))).toBe("5 packages stored");
    expect(problemText(result(23, 703))).toBeNull();
  });

  it("warns apart about entries with a problem", () => {
    expect(problemText(result(23, 703, 2, 1))).toBe(
      "3 entries could not be stored: 2 without a name, 1 not in the right format. Check the tool that made this SBOM.",
    );
  });
});
