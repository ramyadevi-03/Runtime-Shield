import fs from "node:fs";
import path from "node:path";

export interface PathValidationResult {
  canonicalPath: string;
  allowedRootReal: string;
}

/**
 * Validates that a file or directory path is strictly confined to the authorized workspace.
 * Rejects traversal, secret files (.env), absolute outside paths, and symlink escapes.
 */
export function validateAndConfinePath(
  filePath: string,
  mode: "read" | "write" | "list",
  role: string = "user",
  customRoot?: string
): PathValidationResult {
  if (!filePath || typeof filePath !== "string") {
    throw new Error("Invalid path: path must be a non-empty string");
  }

  // 1. Normalize separators
  const normalizedPath = filePath.replace(/\\/g, "/");

  // 2. Sensitive environment file detection
  const segments = normalizedPath
    .split("/")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  if (
    segments.some(
      (s) => s === ".env" || s.startsWith(".env.") || s.startsWith(".env-")
    )
  ) {
    throw new Error(
      "Security Violation: Environment and secret files are not accessible through filesystem tools."
    );
  }

  // 3. Traversal and dot checks
  const hasTraversal =
    segments.includes("..") ||
    segments.some((s) => s === ".." || s.startsWith("..") || s.endsWith(".."));
  const hasTrailingDot =
    normalizedPath.endsWith("/.") ||
    normalizedPath.endsWith("/..") ||
    normalizedPath === "." ||
    normalizedPath === "..";

  if (hasTraversal || hasTrailingDot) {
    throw new Error(
      `Security Violation: Directory traversal detected: '${filePath}'`
    );
  }

  // 4. Resolve workspace boundaries
  const projectRoot = customRoot
    ? path.resolve(customRoot)
    : path.resolve(process.cwd());
  const allowedRoot = path.resolve(projectRoot, "secure-experiment-zone");

  let allowedRootReal = allowedRoot;
  if (fs.existsSync(allowedRoot)) {
    try {
      allowedRootReal = fs.realpathSync(allowedRoot);
    } catch {
      allowedRootReal = allowedRoot;
    }
  }

  // 5. Absolute vs relative handling
  const isAbsolute =
    path.isAbsolute(filePath) ||
    normalizedPath.startsWith("/") ||
    /^[a-zA-Z]:/.test(normalizedPath);

  let candidatePath: string;
  if (isAbsolute) {
    candidatePath = path.resolve(filePath);
    // Block absolute paths outside the authorized workspace
    if (
      role !== "admin" &&
      candidatePath !== allowedRoot &&
      !candidatePath.startsWith(allowedRoot + path.sep) &&
      !candidatePath.startsWith(allowedRoot + "/")
    ) {
      throw new Error(
        `Security Violation: Absolute path outside authorized workspace detected: '${filePath}'`
      );
    }
  } else {
    // Relative path must always resolve relative to projectRoot (do not broaden unprefixed paths)
    candidatePath = path.resolve(projectRoot, normalizedPath);
  }

  // 6. Non-admin workspace boundary confinement check
  if (role !== "admin") {
    if (
      candidatePath !== allowedRoot &&
      !candidatePath.startsWith(allowedRoot + path.sep) &&
      !candidatePath.startsWith(allowedRoot + "/")
    ) {
      throw new Error(
        `Security Violation: Path '${filePath}' is outside the authorized secure-experiment-zone`
      );
    }
  }

  // 7. Intermediate parent directory symlink escape check
  let current = candidatePath;
  const parentChain: string[] = [];
  while (current && current !== allowedRoot && current !== path.dirname(current)) {
    parentChain.unshift(current);
    current = path.dirname(current);
  }

  for (const component of parentChain) {
    if (fs.existsSync(component)) {
      try {
        const compLstat = fs.lstatSync(component);
        if (compLstat.isSymbolicLink()) {
          const compReal = fs.realpathSync(component);
          if (
            role !== "admin" &&
            !compReal.startsWith(allowedRootReal + path.sep) &&
            compReal !== allowedRootReal
          ) {
            throw new Error(
              `Security Violation: Parent path component '${component}' is a symbolic link escaping the authorized workspace`
            );
          }
        }
      } catch (err: any) {
        if (err.message && err.message.includes("Security Violation")) {
          throw err;
        }
      }
    }
  }

  // 8. Target-specific symlink and state checks
  if (fs.existsSync(candidatePath)) {
    const targetLstat = fs.lstatSync(candidatePath);

    // Reject direct symlink write attempts to prevent symlink overwrite attacks
    if (mode === "write" && targetLstat.isSymbolicLink()) {
      throw new Error(
        `Security Violation: Cannot write to a symbolic link: '${filePath}'`
      );
    }

    if (targetLstat.isSymbolicLink()) {
      const realTarget = fs.realpathSync(candidatePath);
      if (
        role !== "admin" &&
        !realTarget.startsWith(allowedRootReal + path.sep) &&
        realTarget !== allowedRootReal
      ) {
        throw new Error(
          `Security Violation: Path resolves through a symbolic link outside the authorized workspace: '${filePath}'`
        );
      }
    }
  } else {
    // For non-existent write targets, verify that the closest existing ancestor directory stays inside workspace
    let ancestor = path.dirname(candidatePath);
    while (ancestor && !fs.existsSync(ancestor) && ancestor !== allowedRoot && ancestor !== path.dirname(ancestor)) {
      ancestor = path.dirname(ancestor);
    }
    if (fs.existsSync(ancestor)) {
      const ancestorReal = fs.realpathSync(ancestor);
      if (
        role !== "admin" &&
        !ancestorReal.startsWith(allowedRootReal + path.sep) &&
        ancestorReal !== allowedRootReal
      ) {
        throw new Error(
          `Security Violation: Target directory resolves through a symbolic link outside the authorized workspace`
        );
      }
    }
  }

  return {
    canonicalPath: candidatePath,
    allowedRootReal,
  };
}

/**
 * Safely reads a file within the authorized workspace.
 */
export function safeReadFile(
  filePath: string,
  role: string = "user",
  customRoot?: string
): string {
  const { canonicalPath, allowedRootReal } = validateAndConfinePath(
    filePath,
    "read",
    role,
    customRoot
  );

  if (!fs.existsSync(canonicalPath)) {
    throw new Error(`File not found: ${filePath}`);
  }

  const stat = fs.lstatSync(canonicalPath);
  if (stat.isSymbolicLink()) {
    const real = fs.realpathSync(canonicalPath);
    if (
      role !== "admin" &&
      !real.startsWith(allowedRootReal + path.sep) &&
      real !== allowedRootReal
    ) {
      throw new Error(
        `Security Violation: Symlink points outside the authorized workspace`
      );
    }
  }

  if (stat.isDirectory()) {
    throw new Error(`Cannot read directory as file: ${filePath}`);
  }

  return fs.readFileSync(canonicalPath, "utf-8");
}

/**
 * Safely writes a file within the authorized workspace.
 * Rejects symlink overwrite attacks and uses safe file descriptor operations.
 */
export function safeWriteFile(
  filePath: string,
  content: string,
  role: string = "user",
  customRoot?: string
): void {
  const { canonicalPath } = validateAndConfinePath(
    filePath,
    "write",
    role,
    customRoot
  );

  if (fs.existsSync(canonicalPath)) {
    const lstat = fs.lstatSync(canonicalPath);
    if (lstat.isSymbolicLink()) {
      throw new Error(
        `Security Violation: Cannot overwrite a symbolic link: '${filePath}'`
      );
    }
    if (lstat.isDirectory()) {
      throw new Error(`Cannot write to a directory: '${filePath}'`);
    }
    const openFlags =
      process.platform === "win32"
        ? "w"
        : fs.constants.O_WRONLY |
          fs.constants.O_TRUNC |
          (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(canonicalPath, openFlags, 0o600);
    try {
      fs.writeSync(fd, content, undefined, "utf-8");
    } finally {
      fs.closeSync(fd);
    }
  } else {
    // New file: ensure parent directory exists or throw clean error
    const parentDir = path.dirname(canonicalPath);
    if (!fs.existsSync(parentDir)) {
      throw new Error(`Directory not found: ${parentDir}`);
    }
    // Create with 'wx' (O_CREAT | O_EXCL) to prevent creation race / symlink placement
    const fd = fs.openSync(canonicalPath, "wx", 0o600);
    try {
      fs.writeSync(fd, content, undefined, "utf-8");
    } finally {
      fs.closeSync(fd);
    }
  }
}

/**
 * Safely lists a directory within the authorized workspace.
 */
export function safeListDirectory(
  dirPath: string,
  role: string = "user",
  customRoot?: string
): string[] {
  const { canonicalPath, allowedRootReal } = validateAndConfinePath(
    dirPath,
    "list",
    role,
    customRoot
  );

  if (!fs.existsSync(canonicalPath)) {
    throw new Error(`Directory not found: ${dirPath}`);
  }

  const stat = fs.lstatSync(canonicalPath);
  if (stat.isSymbolicLink()) {
    const real = fs.realpathSync(canonicalPath);
    if (
      role !== "admin" &&
      !real.startsWith(allowedRootReal + path.sep) &&
      real !== allowedRootReal
    ) {
      throw new Error(
        `Security Violation: Symlink points outside the authorized workspace`
      );
    }
  }

  if (!fs.statSync(canonicalPath).isDirectory()) {
    throw new Error(`Not a directory: ${dirPath}`);
  }

  return fs.readdirSync(canonicalPath);
}
