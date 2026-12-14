import KcAdminClient from "@keycloak/keycloak-admin-client";
import dns from "node:dns";

const keycloakTlsHostname = process.env.KEYCLOAK_TLS_HOSTNAME;
const keycloakConnectIp = process.env.KEYCLOAK_CONNECT_IP;

if (keycloakTlsHostname && keycloakConnectIp) {
  const originalLookup = dns.lookup.bind(dns);
  dns.lookup = ((hostname: string, options: any, callback: any) => {
    if (typeof options === "function") {
      callback = options;
      options = {};
    }
    if (hostname === keycloakTlsHostname) {
      if (options?.all) {
        callback(null, [{ address: keycloakConnectIp, family: 4 }]);
      } else {
        callback(null, keycloakConnectIp, 4);
      }
      return;
    }
    originalLookup(hostname, options, callback);
  }) as typeof dns.lookup;
}

let kc: KcAdminClient | null = null;

export async function getKcClient() {

  if (!kc) {
    kc = new KcAdminClient({
      baseUrl: process.env.KEYCLOAK_URL,
      realmName: process.env.KEYCLOAK_REALM
    });
  }

  const clientId =
    process.env.RUNTIME_SHIELD_KEYCLOAK_PROVIDER_CLIENT_ID ||
    process.env.KEYCLOAK_CLIENT_ID;
  const clientSecret =
    process.env.RUNTIME_SHIELD_KEYCLOAK_PROVIDER_CLIENT_SECRET;
  if (!clientId || !clientSecret) {
    throw new Error(
      "The dedicated Keycloak provider client credentials are not configured."
    );
  }

  await kc.auth({
    grantType: "client_credentials",
    clientId,
    clientSecret,
  });
  return kc;
}