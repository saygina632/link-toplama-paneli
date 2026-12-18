import { defineRailway, project, service } from "railway/iac";
export default defineRailway(() => {
  const web = service("web", {
    start: "DIAG_ONLY=1 node server.js",
    healthcheck: "/health",
  });
  return project("link-toplama-paneli-auth-migration-test", { resources: [web] });
});
