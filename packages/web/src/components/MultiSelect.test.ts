import { describe, expect, it } from "vitest";
import { placeBelowOrAbove } from "./MultiSelect.tsx";

const screen = { width: 1280, height: 800 };

describe("where a filter's list opens", () => {
  it("opens under a button with room below", () => {
    expect(placeBelowOrAbove({ top: 100, bottom: 134, left: 40 }, screen)).toEqual({ left: 40, top: 138, maxHeight: 360 });
  });

  it("opens upward from the last field of a side panel, so no option is cut off", () => {
    // "Found by" at the bottom of the Filters panel: 60px left under it.
    const placed = placeBelowOrAbove({ top: 706, bottom: 740, left: 900 }, screen);
    expect(placed).toEqual({ left: 900, bottom: 98, maxHeight: 360 });
  });

  it("takes the side with more room, and shrinks to it, when neither has the full height", () => {
    const short = { width: 1280, height: 420 };
    // 174px below, 188px above.
    expect(placeBelowOrAbove({ top: 200, bottom: 234, left: 40 }, short)).toEqual({ left: 40, bottom: 224, maxHeight: 188 });
    // 254px below: enough, so it stays under the button.
    expect(placeBelowOrAbove({ top: 120, bottom: 154, left: 40 }, short)).toEqual({ left: 40, top: 158, maxHeight: 254 });
  });

  it("stays inside the window on the right", () => {
    expect(placeBelowOrAbove({ top: 100, bottom: 134, left: 1200 }, screen).left).toBe(1280 - 280 - 8);
  });
});
