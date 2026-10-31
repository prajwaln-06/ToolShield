// Acme Payments internal billing UI (synthetic demo fixture).
// A tiny snippet so deps-doctor has JS dependencies to report on.
"use strict";

const dayjs = require("dayjs");

function formatCents(cents) {
  const sign = cents < 0 ? "-" : "";
  const abs = Math.abs(cents);
  return `${sign}$${Math.floor(abs / 100)}.${String(abs % 100).padStart(2, "0")}`;
}

function invoiceStamp() {
  return dayjs().format("YYYY-MM-DD");
}

module.exports = { formatCents, invoiceStamp };
