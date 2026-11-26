import packageJson from "../../package.json";

import { t } from "@/i18n";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "SOM-SCAN",
  version: packageJson.version,
  copyright: `© ${currentYear}, SOM-SCAN.`,
  meta: {
    title: t("SOM-SCAN — Autonomous Security Assessment Console"),
    description: t("Console for the LLM-driven autonomous security assessment system"),
  },
};
