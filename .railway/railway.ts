import { defineRailway, project, service } from "railway/iac";
export default defineRailway(() => {
  const web = service("web", {
    start: "node auth-store-test.js",
    healthcheck: "/health",
  });
  return project("link-toplama-paneli-auth-migration-test", { resources: [web] });
});
