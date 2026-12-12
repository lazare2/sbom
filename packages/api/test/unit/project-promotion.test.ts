import { describe, expect, it } from "vitest";
import { comparePromotion } from "../../src/modules/environments/environment.service.js";
import { stateOf } from "../../src/modules/projects/project-insight.service.js";

const build = (commitSha: string | null, imageRef: string | null = null) => ({
  build: { commitSha, imageRef, buildNumber: null, branch: null },
});

describe("comparePromotion", () => {
  it("is the same build when the commits match, whatever their case", () => {
    expect(comparePromotion(build("ABC123"), build("abc123"))).toBe("same");
  });

  it("is a different build when the commits differ, even with the same image", () => {
    expect(comparePromotion(build("abc", "img:1"), build("def", "img:1"))).toBe("different");
  });

  it("falls back to the image when a side has no commit", () => {
    expect(comparePromotion(build(null, "img:1"), build("abc", "img:1"))).toBe("same");
    expect(comparePromotion(build(null, "img:1"), build(null, "img:2"))).toBe("different");
  });

  it("cannot tell when neither commit nor image can be compared", () => {
    expect(comparePromotion(build(null), build("abc"))).toBe("unknown");
    expect(comparePromotion({ build: null }, build("abc"))).toBe("unknown");
  });
});

describe("finding state across environments", () => {
  const deployed = ["test", "preprod", "prod"];

  it("is everywhere when every deployed environment has it", () => {
    expect(stateOf(["test", "preprod", "prod"], deployed, "prod")).toBe("everywhere");
  });

  it("is fixed-not-deployed when the last stage has it and an earlier one does not", () => {
    expect(stateOf(["prod"], deployed, "prod")).toBe("fixed-not-deployed");
    expect(stateOf(["preprod", "prod"], deployed, "prod")).toBe("fixed-not-deployed");
  });

  it("is not-yet-downstream when only earlier stages have it", () => {
    expect(stateOf(["test"], deployed, "prod")).toBe("not-yet-downstream");
    expect(stateOf(["test", "preprod"], deployed, "prod")).toBe("not-yet-downstream");
  });

  it("is everywhere for a project deployed to one environment", () => {
    expect(stateOf(["test"], ["test"], "test")).toBe("everywhere");
  });
});
