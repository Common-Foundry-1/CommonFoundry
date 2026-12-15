import { describe, expect, it } from "vitest";

import { buildPaymentLink, looksLikePaymentLink, parsePaymentLink } from "./paymentRequest";

const address = "cmfd1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0jqgkjt3c";

describe("payment links", () => {
  it("builds a plain link when there is nothing to request", () => {
    expect(buildPaymentLink(address)).toBe(`cmfd:${address}`);
    expect(buildPaymentLink(address, { amount: "", message: "  " })).toBe(`cmfd:${address}`);
  });

  it("builds and reads back an amount, label and message", () => {
    const link = buildPaymentLink(address, { amount: "1250.5", label: "Pool payout", message: "Invoice #42 & more" });
    expect(link).toBe(`cmfd:${address}?amount=1250.50000000&label=Pool%20payout&message=Invoice%20%2342%20%26%20more`);
    expect(parsePaymentLink(link)).toEqual({
      address,
      amount: "1250.50000000",
      label: "Pool payout",
      message: "Invoice #42 & more",
    });
  });

  it("leaves plain addresses to the address reader", () => {
    expect(parsePaymentLink(address)).toBeNull();
    expect(parsePaymentLink("ab".repeat(32))).toBeNull();
    expect(looksLikePaymentLink(" CMFD:abc")).toBe(true);
  });

  it("accepts an upper-case scheme, plus signs as spaces and unknown optional parameters", () => {
    expect(parsePaymentLink(`CMFD:${address}?message=thanks+a+lot&foo=bar`)).toEqual({ address, message: "thanks a lot" });
  });

  it("refuses links it cannot honor", () => {
    expect(parsePaymentLink("cmfd:")).toEqual({ error: "This payment link has no address." });
    expect(parsePaymentLink(`cmfd:${address}?amount=1.123456789`)).toHaveProperty("error");
    expect(parsePaymentLink(`cmfd:${address}?amount=0`)).toHaveProperty("error");
    expect(parsePaymentLink(`cmfd:${address}?amount=-1`)).toHaveProperty("error");
    expect(parsePaymentLink(`cmfd:${address}?amount=1&amount=2`)).toHaveProperty("error");
    expect(parsePaymentLink(`cmfd:${address}?req-expires=99`)).toHaveProperty("error");
    expect(parsePaymentLink(`cmfd:${address}?message=%E0%A4%A`)).toHaveProperty("error");
    expect(parsePaymentLink(`cmfd:${address}?message=${"x".repeat(1_100)}`)).toHaveProperty("error");
  });

  it("strips control characters and bounds the text it shows", () => {
    const parsed = parsePaymentLink(`cmfd:${address}?label=a%0Ab&message=${"y".repeat(300)}`);
    expect(parsed).toEqual({ address, label: "a b", message: "y".repeat(120) });
  });
});
