import QRCode from "qrcode";

import { PHISHING_ORIGIN } from "../swds/config.js";

export const PHISHING_ENTRY_URL = `${PHISHING_ORIGIN}/`;

export function createPhishingQrSvg(): Promise<string> {
  return QRCode.toString(PHISHING_ENTRY_URL, {
    type: "svg",
    errorCorrectionLevel: "H",
    margin: 2,
    width: 512,
    color: { dark: "#102f44", light: "#ffffff" },
  });
}
