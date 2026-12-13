import fs from "fs";
import crypto from "crypto";
import path from "path";
import { execSync } from "child_process";

export function resolveExpectedSpiffeId(): string {
    if (process.env.SPIFFE_EXPECTED_ID) {
        return process.env.SPIFFE_EXPECTED_ID;
    }
    if (process.env.SPIFFE_WORKLOAD_ID) {
        return process.env.SPIFFE_WORKLOAD_ID;
    }
    if (process.env.PROVIDER_NAME) {
        const sanitized = process.env.PROVIDER_NAME.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, "-");
        if (sanitized) {
            return `spiffe://runtime-shield/workload/${sanitized}`;
        }
    }
    return "spiffe://runtime-shield/keycloak-mcp";
}

/**
 * Verify SPIFFE identity by communicating with the SPIRE agent
 * and validating the SVID certificate against the trust bundle
 */
export async function verifySpiffeIdentity(): Promise<{
    valid: boolean;
    spiffe_id?: string;
    error?: string;
}> {
    const bundlePath = process.env.SPIFFE_BUNDLE_PATH || "";
    const svidPath = process.env.SPIFFE_SVID_PATH || "";
    const isStrict = process.env.SPIFFE_ENABLED === "true" && process.env.LOCAL_DEV_MODE !== "true";
    const expectedId = resolveExpectedSpiffeId();

    // 1. Try Live Attestation dynamically via SPIRE Agent container CLI (UID 1003)
    try {
        // Query as UID 1003 inside container
        const output = execSync("docker exec -u 1003 spire-agent /opt/spire/bin/spire-agent api fetch x509 -output json", { stdio: "pipe", encoding: "utf8" });
        const data = JSON.parse(output);
        const matched = data.svids?.[0]; // SPIRE guarantees exactly 1 SVID under UID 1003
        
        if (matched && matched.spiffe_id === expectedId) {
            console.error(`✅ SPIFFE Workload Identity Verified (Live SPIRE UID 1003): ${matched.spiffe_id}`);
            console.error(`SPIFFE_SOURCE=workload_api`);
            return { valid: true, spiffe_id: matched.spiffe_id };
        }
    } catch (err: any) {
        // CLI or Docker command failed - continue
    }

    // 2. Try CLI fallback natively on host
    try {
        const output = execSync('spire-agent api fetch x509', { stdio: 'pipe', encoding: 'utf8' });
        if (output.includes("SPIFFE ID:")) {
            const spiffeId = output.match(/SPIFFE ID:\s+([^\s]+)/)?.[1];
            if (spiffeId === expectedId) {
                console.error(`✅ SPIFFE Workload Identity Verified (SPIRE CLI): ${spiffeId}`);
                console.error(`SPIFFE_SOURCE=workload_api`);
                return { valid: true, spiffe_id: spiffeId };
            }
        }
    } catch (e) {
        // CLI failed/missing - silenced cleanly
    }

    // 3. Try Local Cryptographic Attestation (SVID on disk) - allowed even in strict mode inside Docker
    if (svidPath && fs.existsSync(svidPath)) {
        try {
            const svidData = fs.readFileSync(svidPath);
            const spiffeId = extractSpiffeIdFromCert(svidData);
            if (spiffeId) {
                if (spiffeId !== expectedId) {
                    return {
                        valid: false,
                        error: `Local SVID SPIFFE ID '${spiffeId}' does not match expected workload '${expectedId}'`
                    };
                }
                if (bundlePath && fs.existsSync(bundlePath)) {
                    const isValid = await validateSVIDAgainstBundle(svidData, bundlePath);
                    if (!isValid) {
                        return { valid: false, error: "Local SVID failed cryptographic X.509 validation against trust bundle" };
                    }
                } else if (isStrict) {
                    return { valid: false, error: "SPIFFE trust bundle is required in strict mode" };
                }
                console.error(`✅ SPIFFE Workload Identity Verified (Local SVID Disk): ${spiffeId}`);
                console.error(`SPIFFE_SOURCE=local_svid`);
                return { valid: true, spiffe_id: spiffeId };
            }
        } catch (err: any) {
            // Attestation error
        }
    }

    // 4. Verification failed — check if dev bypass is allowed
    if (!isStrict) {
        console.warn(`⚠️ SPIRE agent not responsive — LOCAL_DEV_MODE bypass active`);
        console.error(`SPIFFE_SOURCE=dev_bypass`);
        return {
            valid: true,
            spiffe_id: process.env.SPIFFE_BRIDGE_ID || "spiffe://runtime-shield/bridge-dev-bypass",
            error: "SPIRE agent not responsive, bypassed via local dev mode"
        };
    }

    // Hard fail in production strict mode
    console.error(`❌ SPIRE Agent not responsive & no valid local SVID. Strict Mode Blocks Startup.`);
    return {
        valid: false,
        error: "SPIFFE verification failed: SPIRE agent not available and no valid CA-signed local SVID found on disk."
    };
}
function extractSpiffeIdFromCert(certData: Buffer): string | null {
    try {
        const cert = new crypto.X509Certificate(certData);
        const san = cert.subjectAltName || "";
        for (const entry of san.split(",")) {
            const trimmed = entry.trim();
            if (trimmed.startsWith("URI:spiffe://")) {
                return trimmed.slice(4);
            }
        }
    } catch {
        return null;
    }
    return null;
}

async function validateSVIDAgainstBundle(svidData: Buffer, bundlePath: string): Promise<boolean> {
    if (!fs.existsSync(bundlePath)) return false;
    try {
        const leaf = new crypto.X509Certificate(svidData);
        const now = Date.now();
        const validFrom = Date.parse(leaf.validFrom);
        const validTo = Date.parse(leaf.validTo);
        if (Number.isNaN(validFrom) || Number.isNaN(validTo) || now < validFrom || now > validTo) {
            return false;
        }
        const bundlePem = fs.readFileSync(bundlePath, "utf8");
        const pemBlocks = bundlePem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
        for (const block of pemBlocks) {
            const caCert = new crypto.X509Certificate(block);
            if (leaf.checkIssued(caCert) && leaf.verify(caCert.publicKey)) {
                return true;
            }
        }
        return false;
    } catch {
        return false;
    }
}

export default function verifySpiffeIdentitySync(): boolean {
    const socketPath = process.env.SPIRE_AGENT_SOCKET || (process.platform === "win32" ? "C:\\ProgramData\\spire\\agent\\public\\api.sock" : "/tmp/spire-agent/public/api.sock");
    return fs.existsSync(socketPath);
}