import { describe, expect, it } from "vitest";
import { delegationRecordFor, parseDelegationValue, parseDnsRecordValue } from "./protocol.js";

describe("sfa1 delegation records", () => {
  it("builds the record an extra domain publishes", () => {
    expect(delegationRecordFor("News.Example.org", "Example.com")).toEqual({
      name: "_sendforai.news.example.org",
      type: "TXT",
      value: "v=sfa1; delegate=example.com",
    });
  });

  it("parses delegate values and ignores everything else", () => {
    expect(parseDelegationValue("v=sfa1; delegate=Example.com")).toEqual({ delegate: "example.com" });
    expect(parseDelegationValue("v=sfa1;delegate=example.com;")).toEqual({ delegate: "example.com" });
    expect(parseDelegationValue("v=sfa2; delegate=example.com")).toBeNull();
    expect(parseDelegationValue("v=sfa1; k=ed25519; p=AAAA")).toBeNull();
    expect(parseDelegationValue("v=sfa1; delegate=not a domain")).toBeNull();
  });

  it("key records still parse as keys, not delegations", () => {
    expect(parseDnsRecordValue("v=sfa1; delegate=example.com")).toBeNull();
    expect(parseDnsRecordValue("v=sfa1; k=ed25519; p=AAAA")).toEqual({ publicKeyBase64: "AAAA" });
  });
});
