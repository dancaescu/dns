import { main } from "./dnssec/service.js";
const role=process.argv.includes("--publisher")?"publisher":"worker";
main(role).catch(()=>{console.error(`DNSSEC ${role} stopped: startup or configuration failure`);process.exitCode=1;});
