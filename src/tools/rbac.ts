import jwt from "jsonwebtoken";
import fetch from "node-fetch";

let cachedKeys: any = null;
let lastFetchTime = 0;

export async function prefetchJwks(): Promise<void> {
    if (process.env.RUNTIME_SHIELD_JWKS_JSON) {
        const jwks: any = JSON.parse(process.env.RUNTIME_SHIELD_JWKS_JSON);
        if (Array.isArray(jwks?.keys) && jwks.keys.length > 0) {
            cachedKeys = jwks.keys;
            lastFetchTime = Date.now();
            return;
        }
    }
    const keycloakUrl = process.env.KEYCLOAK_URL;
    const realm = process.env.KEYCLOAK_REALM;
    if (!keycloakUrl || !realm) {
        return;
    }
    const url = `${keycloakUrl}/realms/${realm}/protocol/openid-connect/certs`;
    const res = await fetch(url);
    if (!res.ok) {
        throw new Error(`Failed to fetch JWKS from Keycloak: ${res.statusText}`);
    }
    const jwks: any = await res.json();
    cachedKeys = jwks.keys || [];
    lastFetchTime = Date.now();
}

async function getPublicKey(kid: string): Promise<string> {
    const now = Date.now();
    if (!cachedKeys || (now - lastFetchTime > 5 * 60 * 1000)) {
        const keycloakUrl = process.env.KEYCLOAK_URL;
        const realm = process.env.KEYCLOAK_REALM;
        if (!keycloakUrl || !realm) {
            throw new Error("Fatal Error: KEYCLOAK_URL or KEYCLOAK_REALM not configured in environment variables");
        }
        try {
            await prefetchJwks();
        } catch (err: any) {
            if (!cachedKeys) {
                throw err;
            }
        }
    }

    const key = cachedKeys.find((k: any) => k.kid === kid);
    if (!key) {
        throw new Error(`Key with kid ${kid} not found in Keycloak JWKS`);
    }

    if (!key.x5c || key.x5c.length === 0) {
        throw new Error(`No x5c certificate found for kid ${kid}`);
    }

    // Format the base64 x5c DER cert into PEM format
    const pem = `-----BEGIN CERTIFICATE-----\n${key.x5c[0]}\n-----END CERTIFICATE-----`;
    return pem;
}

export interface AuthContext {
  requestId: string | number;
  jitToken: string;
  jitClaims?: any;
  requiredScope?: string;
  requiredRole?: string;
  expectedResource?: string;
  expectedTool?: string;
  workloadSpiffeId?: string;
  expectedWorkloadId?: string;
  trustedWorkload?: boolean;
  source: "bridge";
}

export function validateAuthorizationDetails(
    details: unknown,
    expectedTool?: string,
    expectedResource?: string,
    required = false
): boolean {
    if (details === undefined || details === null) {
        return !required;
    }
    if (!Array.isArray(details) || details.length === 0) {
        return false;
    }
    return details.some((entry: any) => {
        if (!entry || typeof entry !== "object") return false;
        if (entry.type !== "runtime_shield_tool") return false;
        if (expectedTool && (!Array.isArray(entry.tools) || !entry.tools.includes(expectedTool))) {
            return false;
        }
        if (expectedResource) {
            const inLocations = Array.isArray(entry.locations) && entry.locations.includes(expectedResource);
            if (entry.identifier !== expectedResource && !inLocations) {
                return false;
            }
        }
        return true;
    });
}

export async function verifyAuthContext(context: AuthContext): Promise<any> {
    if (!context.jitToken) {
        throw new Error("No JIT token found in Auth Context");
    }

    // Workload attestation check (SPIFFE)
    if (context.workloadSpiffeId) {
        if (context.trustedWorkload === false) {
            throw new Error(`Security Violation: Untrusted workload identity: ${context.workloadSpiffeId}`);
        }
        console.error(`🔒 [JIT Security Gateway] Trusted Workload SVID bound & verified: ${context.workloadSpiffeId}`);
    }

    const expectedScope = context.requiredScope || "";
    const strictResourceAud = process.env.RUNTIME_SHIELD_STRICT_RESOURCE_AUD === "true";
    const expectedResource = context.expectedResource || process.env.RUNTIME_SHIELD_RESOURCE_URI;
    const expectedAudience = (strictResourceAud && expectedResource)
        ? expectedResource
        : (process.env.KEYCLOAK_AUDIENCE || process.env.KEYCLOAK_CLIENT_ID || "runtime-shield-jit");
    const expectedRole = context.requiredRole;

    const decoded = await verifyJitToken(
        context.jitToken,
        expectedScope,
        expectedAudience,
        expectedRole,
        expectedResource,
        context.expectedTool
    );
    if (!context.expectedWorkloadId || decoded.workload_id !== context.expectedWorkloadId) {
        throw new Error("JIT token workload is not bound to the trusted Runtime Shield gateway");
    }
    context.jitClaims = decoded;
    return decoded;
}

export async function verifyJitToken(
    token: string,
    expectedScope: string,
    expectedAudience: string,
    expectedRole?: string,
    expectedResource?: string,
    expectedTool?: string
): Promise<any> {
    if (!token) {
        throw new Error("No authentication token provided");
    }

    // Decode token header to extract dynamic kid
    const decodedHeader: any = jwt.decode(token, { complete: true });
    
    // Developer Mode HS256 Support for Mock Login option
    const isDev = process.env.LOCAL_DEV_MODE === "true";
    if (isDev && decodedHeader?.header?.alg === "HS256") {
        try {
            const decoded: any = jwt.verify(token, "secret", {
                algorithms: ["HS256"],
            });
            
            // Scope verification
            const scope = decoded.scope || "";
            const scopes = typeof scope === "string" ? scope.split(" ") : [];
            if (expectedScope && !scopes.includes(expectedScope)) {
                throw new Error(`Token missing required scope: ${expectedScope}`);
            }

            // Role verification
            if (expectedRole) {
                const roles = decoded.realm_access?.roles || decoded.roles || [];
                if (!roles.includes(expectedRole)) {
                    throw new Error(`User does not possess required role: ${expectedRole}`);
                }
            }

            return decoded;
        } catch (err: any) {
            console.error(`⚠️ [JIT Security Gateway] HS256 JIT mock verification failed: ${err.message}`);
        }
    }

    if (!decodedHeader || !decodedHeader.header || !decodedHeader.header.kid) {
        throw new Error("Invalid JWT token format or missing kid header");
    }

    const kid = decodedHeader.header.kid;
    const cert = await getPublicKey(kid);

    const keycloakUrl = process.env.KEYCLOAK_URL;
    const realm = process.env.KEYCLOAK_REALM;
    if (!keycloakUrl || !realm) {
        throw new Error("Fatal Error: KEYCLOAK_URL or KEYCLOAK_REALM not configured in environment variables");
    }
    const expectedIssuer = `${process.env.KEYCLOAK_ISSUER_URL || keycloakUrl}/realms/${realm}`;

    // Cryptographic validation using jsonwebtoken (without strict audience check inside verify, as public client tokens might not have aud claim)
    const decoded: any = jwt.verify(token, cert, {
        algorithms: ["RS256"],
        issuer: expectedIssuer,
    });

    if (!decoded) {
        throw new Error("JWT cryptographic validation failed");
    }

    // Dynamic audience verification (RFC 8707 resource indicator takes precedence;
    // azp fallback is only permitted when no explicit resource indicator is bound).
    const aud = decoded.aud;
    const azp = decoded.azp;
    let audValid = false;

    if (aud) {
        const audiences = Array.isArray(aud) ? aud : [aud];
        if (audiences.includes(expectedAudience)) {
            audValid = true;
        }
    }

    if (!expectedResource && azp && azp === expectedAudience) {
        audValid = true;
    }

    if (!audValid) {
        if (aud) {
            throw new Error(`jwt audience invalid. expected: ${expectedAudience}, got: ${JSON.stringify(aud)}`);
        } else if (azp && !expectedResource) {
            throw new Error(`jwt authorized party (azp) invalid. expected: ${expectedAudience}, got: ${azp}`);
        } else {
            throw new Error("Missing aud claim in JWT token");
        }
    }

    // RFC 9396 authorization_details verification when present or required
    const requireRar = process.env.RUNTIME_SHIELD_REQUIRE_RAR === "true";
    if (!validateAuthorizationDetails(decoded.authorization_details, expectedTool, expectedResource, requireRar)) {
        throw new Error(`Token authorization_details do not match tool '${expectedTool || "any"}' / resource '${expectedResource || "any"}'`);
    }

    // Scope verification
    const scope = decoded.scope || "";
    const scopes = typeof scope === "string" ? scope.split(" ") : [];
    if (expectedScope && !scopes.includes(expectedScope)) {
        throw new Error(`Token missing required scope: ${expectedScope}`);
    }

    // Role verification
    if (expectedRole) {
        const roles = decoded.realm_access?.roles || [];
        if (!roles.includes(expectedRole)) {
            throw new Error(`User does not possess required role: ${expectedRole}`);
        }
    }

    return decoded;
}

export function getUserRoles(token: string): string[] {

    const decoded: any = jwt.decode(token);

    if (!decoded || !decoded.realm_access) {
        throw new Error("Invalid token");
    }

    return decoded.realm_access.roles || [];
}

export function checkRole(userRoles: string[], allowedRoles: string[]) {

    const allowed = userRoles.some(role =>
        allowedRoles.includes(role)
    );

    if (!allowed) {
        throw new Error("Unauthorized tool access");
    }
}
