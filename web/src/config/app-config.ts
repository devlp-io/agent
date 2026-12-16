import packageJson from "../../package.json";

import { t } from "@/i18n";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "SOMSCAN",
  version: packageJson.version,
  copyright: `© ${currentYear}, SOMSCAN.`,
  meta: {
    title: t("SOMSCAN"),
    description: t("Console for the LLM-driven autonomous security assessment system"),
  },
};
