"use client";

import { useEffect, useState } from "react";

import { auth, type CurrentUser } from "@/lib/auth";
import { platformApi } from "@/lib/platform-api";

const FALLBACK: CurrentUser = { id: "1", name: "SOM-SCAN", username: "somscan", email: "", avatar: "", role: "operator" };

export function useCurrentUser(): CurrentUser {
  const [user, setUser] = useState<CurrentUser>(FALLBACK);

  useEffect(() => {
    const u = auth.getCurrentUser();
    if (u) setUser(u);
    platformApi
      .me()
      .then(({ user: pu }) => {
        setUser({
          id: pu.id,
          name: pu.display_name || pu.email || "SOM-SCAN",
          username: pu.email || "somscan",
          email: pu.email,
          avatar: "",
          role: pu.role,
        });
      })
      .catch(() => {});
  }, []);

  return user;
}
