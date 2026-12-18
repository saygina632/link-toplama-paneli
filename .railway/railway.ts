import { defineRailway, project, service } from "railway/iac";
export default defineRailway(() => {
 const web=service("web",{start:"node archive-test.js",healthcheck:"/health"});
 return project("link-toplama-paneli-archive-test",{resources:[web]});
});
