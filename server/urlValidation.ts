/**
 * URL validation + parsing.
 *
 * SECURITY: this module NEVER makes a network request. We only analyse the URL
 * string. Do not add fetching/DNS/WHOIS here without a full SSRF review.
 */
import { parse as parseTld } from "tldts";
import { settings } from "./config.ts";

export class InvalidURL extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidURL";
  }
}

export interface ParsedURL {
  normalized: string;
  scheme: string;
  netloc: string;
  hostname: string;
  subdomain: string;
  domain: string;
  suffix: string;
  port: number | null;
  path: string;
  query: string;
}

export function normalizeAndParse(raw: unknown): ParsedURL {
  if (typeof raw !== "string") {
    throw new InvalidURL("Enter a URL to scan.");
  }
  let url = raw.trim();
  if (!url) {
    throw new InvalidURL("Enter a URL to scan.");
  }
  if (url.length > settings.maxUrlLength) {
    throw new InvalidURL(`URL is too long (max ${settings.maxUrlLength} characters).`);
  }
  for (let i = 0; i < url.length; i++) {
    const code = url.charCodeAt(i);
    if (/\s/.test(url[i]) || code < 32) {
      throw new InvalidURL("URL must not contain spaces or control characters.");
    }
  }

  if (!url.includes("://")) {
    // Reject non-http(s) explicit schemes like javascript:alert(1) or data:text/html
    const schemeMatch = url.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
    if (schemeMatch && !schemeMatch[1].includes(".")) {
      const candidateScheme = schemeMatch[1].toLowerCase();
      if (candidateScheme !== "http" && candidateScheme !== "https") {
        throw new InvalidURL("Only http and https URLs can be scanned.");
      }
    }
    url = "http://" + url;
  }

  const schemeIdx = url.indexOf("://");
  const rawScheme = url.slice(0, schemeIdx).toLowerCase();
  if (rawScheme !== "http" && rawScheme !== "https") {
    throw new InvalidURL("Only http and https URLs can be scanned.");
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url);
  } catch {
    throw new InvalidURL("That doesn't look like a valid URL.");
  }

  const scheme = parsedUrl.protocol.replace(/:$/, "").toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    throw new InvalidURL("Only http and https URLs can be scanned.");
  }

  const rest = url.slice(schemeIdx + 3);
  const authEnd = rest.search(/[/?#]/);
  const netloc = authEnd === -1 ? rest : rest.slice(0, authEnd);
  const afterAuth = authEnd === -1 ? "" : rest.slice(authEnd);
  const hashIdx = afterAuth.indexOf("#");
  const pathAndQuery = hashIdx === -1 ? afterAuth : afterAuth.slice(0, hashIdx);
  const qIdx = pathAndQuery.indexOf("?");
  const path = qIdx === -1 ? pathAndQuery : pathAndQuery.slice(0, qIdx);
  const query = qIdx === -1 ? "" : pathAndQuery.slice(qIdx + 1);

  const atIdx = netloc.lastIndexOf("@");
  const hostPort = atIdx === -1 ? netloc : netloc.slice(atIdx + 1);

  let port: number | null = null;
  if (hostPort.startsWith("[")) {
    const closeBracket = hostPort.indexOf("]");
    if (closeBracket === -1) {
      throw new InvalidURL("That doesn't look like a valid URL.");
    }
    const afterBracket = hostPort.slice(closeBracket + 1);
    if (afterBracket.startsWith(":")) {
      const portStr = afterBracket.slice(1);
      if (portStr) {
        if (!/^\d+$/.test(portStr)) {
          throw new InvalidURL("That doesn't look like a valid URL.");
        }
        const n = Number(portStr);
        if (n < 0 || n > 65535) {
          throw new InvalidURL("That doesn't look like a valid URL.");
        }
        port = n;
      }
    }
  } else if (hostPort.includes(":")) {
    const colonIdx = hostPort.lastIndexOf(":");
    const portStr = hostPort.slice(colonIdx + 1);
    if (portStr) {
      if (!/^\d+$/.test(portStr)) {
        throw new InvalidURL("That doesn't look like a valid URL.");
      }
      const n = Number(portStr);
      if (n < 0 || n > 65535) {
        throw new InvalidURL("That doesn't look like a valid URL.");
      }
      port = n;
    }
  } else if (parsedUrl.port) {
    port = Number(parsedUrl.port);
  }

  const host = parsedUrl.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || (!host.includes(".") && !host.includes(":"))) {
    throw new InvalidURL("URL needs a valid host name, like example.com.");
  }

  const tld = parseTld(host);
  let subdomain = "";
  let domain = "";
  let suffix = "";

  if (tld.isIp) {
    domain = host;
  } else if (tld.domain) {
    subdomain = tld.subdomain ?? "";
    domain = tld.domainWithoutSuffix ?? "";
    suffix = tld.publicSuffix ?? "";
  } else {
    const bits = host.split(".");
    subdomain = bits.length > 2 ? bits.slice(0, -2).join(".") : "";
    domain = bits.length >= 2 ? bits[bits.length - 2] : host;
    suffix = bits.length >= 2 ? bits[bits.length - 1] : "";
  }

  return {
    normalized: url,
    scheme,
    netloc,
    hostname: host,
    subdomain,
    domain,
    suffix,
    port,
    path,
    query,
  };
}
