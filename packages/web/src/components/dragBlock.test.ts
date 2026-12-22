import { describe, expect, it } from "vitest";
import { dragBlock } from "./ui.tsx";

// #, Name, then two groups of three number columns, then a date.
const start = [30, 200, 60, 80, 60, 60, 80, 60, 110];
const min = [30, 60, 40, 40, 40, 40, 40, 40, 90];
const blocks = [[0], [1], [2, 3, 4], [5, 6, 7], [8]];
const sum = (w: number[]) => w.reduce((a, b) => a + b, 0);

describe("dragBlock", () => {
  it("shrinks every column of a group, not only the last one", () => {
    const { widths, first } = dragBlock(start, min, blocks, 3, -40);
    expect(first).toBe(3);
    expect(widths.slice(5, 8)).toEqual([50, 60, 50]);
    expect(widths.slice(0, 5)).toEqual(start.slice(0, 5));
  });

  it("stops at the minimum and goes on with the columns before it", () => {
    // The group can give 80, the group before it the other 20.
    const { widths, first } = dragBlock(start, min, blocks, 3, -100);
    expect(first).toBe(2);
    expect(widths.slice(5, 8)).toEqual([40, 40, 40]);
    expect(widths.slice(2, 5)).toEqual([55, 70, 55]);
    expect(sum(widths)).toBe(sum(start) - 100);
  });

  it("never makes any column narrower than its minimum", () => {
    const { widths } = dragBlock(start, min, blocks, 4, -5000);
    expect(widths).toEqual(min);
  });

  it("widens a group in proportion and leaves the rest to the layout", () => {
    const { widths, first } = dragBlock(start, min, blocks, 2, 100);
    expect(first).toBe(2);
    expect(widths.slice(2, 5)).toEqual([90, 120, 90]);
  });

  it("does not push a column that is already below its minimum wider", () => {
    const { widths } = dragBlock([48, 100], [60, 60], [[0], [1]], 1, -100);
    expect(widths).toEqual([48, 60]);
  });
});
