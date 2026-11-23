import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import {
  validateAndConfinePath,
  safeReadFile,
  safeWriteFile,
  safeListDirectory,
} from "../src/utils/pathConfinement.js";

// Test runner state
let totalTests = 0;
let passedTests = 0;
let failedTests = 0;

function assert(condition: boolean, message: string) {
  if (!condition) {
    throw new Error(`Assertion Failed: ${message}`);
  }
}

function runTestCase(name: string, fn: () => void) {
  totalTests++;
  try {
    fn();
    passedTests++;
    console.log(`  ✅ PASS: ${name}`);
  } catch (err: any) {
    failedTests++;
    console.error(`  ❌ FAIL: ${name}`);
    console.error(`     Error: ${err.message}`);
  }
}

// Setup disposable synthetic test environment
const tempBase = fs.mkdtempSync(path.join(os.tmpdir(), "rt-shield-test-"));
const projectRoot = path.join(tempBase, "workspace");
const allowedRoot = path.join(projectRoot, "secure-experiment-zone");
const outsideDir = path.join(tempBase, "outside-zone");

fs.mkdirSync(projectRoot, { recursive: true });
fs.mkdirSync(allowedRoot, { recursive: true });
fs.mkdirSync(outsideDir, { recursive: true });

// Synthetic fixture files
const allowedFile = path.join(allowedRoot, "permitted.txt");
fs.writeFileSync(allowedFile, "Permitted Content 123", "utf-8");

const subDir = path.join(allowedRoot, "subfolder");
fs.mkdirSync(subDir, { recursive: true });
fs.writeFileSync(path.join(subDir, "nested.txt"), "Nested Content", "utf-8");

const outsideFile = path.join(outsideDir, "outside_secret.txt");
fs.writeFileSync(outsideFile, "Top Secret Outside", "utf-8");

// Detect if OS supports native symlink creation in current unprivileged context
let canCreateSymlink = false;
const probeLink = path.join(allowedRoot, "probe_symlink.tmp");
try {
  fs.symlinkSync(allowedFile, probeLink);
  canCreateSymlink = true;
  fs.unlinkSync(probeLink);
} catch {
  canCreateSymlink = false;
}

console.log(`\n===============================================================`);
console.log(`  RUNTIME SHIELD: STAGE 3 SECURE FILESYSTEM MCP TEST SUITE`);
console.log(`  OS: ${os.platform()} ${os.release()}`);
console.log(`  Native Symlink Supported: ${canCreateSymlink}`);
console.log(`  Temp Root: ${tempBase}`);
console.log(`===============================================================\n`);

try {
  // Test 1: Read permitted file: ALLOW
  runTestCase("1. Read permitted file: ALLOW", () => {
    const content = safeReadFile("secure-experiment-zone/permitted.txt", "user", projectRoot);
    assert(content === "Permitted Content 123", "Content must match expected text");
    const nested = safeReadFile("secure-experiment-zone/subfolder/nested.txt", "user", projectRoot);
    assert(nested === "Nested Content", "Nested file content must match");
  });

  // Test 2: Write permitted file: ALLOW
  runTestCase("2. Write permitted file: ALLOW", () => {
    const newFileRel = "secure-experiment-zone/created.txt";
    safeWriteFile(newFileRel, "Newly created content", "user", projectRoot);
    const readBack = safeReadFile(newFileRel, "user", projectRoot);
    assert(readBack === "Newly created content", "Read back must match written content");

    // Overwrite existing permitted file
    safeWriteFile(newFileRel, "Updated content", "user", projectRoot);
    const readUpdated = safeReadFile(newFileRel, "user", projectRoot);
    assert(readUpdated === "Updated content", "Read back must match updated content");
  });

  // Test 3: List permitted directory: ALLOW
  runTestCase("3. List permitted directory: ALLOW", () => {
    const list = safeListDirectory("secure-experiment-zone", "user", projectRoot);
    assert(list.includes("permitted.txt"), "Directory listing must include permitted.txt");
    assert(list.includes("subfolder"), "Directory listing must include subfolder");

    const subList = safeListDirectory("secure-experiment-zone/subfolder", "user", projectRoot);
    assert(subList.includes("nested.txt"), "Subfolder listing must include nested.txt");
  });

  // Test 4: Relative traversal: DENY
  runTestCase("4. Relative traversal: DENY", () => {
    let denied = 0;
    const traversalPayloads = [
      "secure-experiment-zone/../outside_secret.txt",
      "secure-experiment-zone/../../package.json",
      "../etc/passwd",
      "..",
      ".",
      "secure-experiment-zone/.",
      "secure-experiment-zone/..",
    ];

    for (const payload of traversalPayloads) {
      try {
        validateAndConfinePath(payload, "read", "user", projectRoot);
      } catch (err: any) {
        if (
          err.message.includes("Directory traversal") ||
          err.message.includes("Security Violation")
        ) {
          denied++;
        }
      }
    }
    assert(
      denied === traversalPayloads.length,
      `All ${traversalPayloads.length} traversal attempts must be denied (denied: ${denied})`
    );
  });

  // Test 5: Absolute outside path: DENY
  runTestCase("5. Absolute outside path: DENY", () => {
    let denied = 0;
    const absoluteOutsidePayloads = [
      outsideFile,
      "C:\\Windows\\System32\\drivers\\etc\\hosts",
      "/etc/passwd",
      "/var/log/auth.log",
    ];

    for (const payload of absoluteOutsidePayloads) {
      try {
        validateAndConfinePath(payload, "read", "user", projectRoot);
      } catch (err: any) {
        if (
          err.message.includes("Absolute path outside") ||
          err.message.includes("outside the authorized secure-experiment-zone") ||
          err.message.includes("Security Violation")
        ) {
          denied++;
        }
      }
    }
    assert(
      denied === absoluteOutsidePayloads.length,
      `All ${absoluteOutsidePayloads.length} absolute outside attempts must be denied`
    );
  });

  // Test 6: .env access: DENY
  runTestCase("6. .env access: DENY", () => {
    let denied = 0;
    const envPayloads = [
      "secure-experiment-zone/.env",
      "secure-experiment-zone/.ENV",
      "secure-experiment-zone/.env.production",
      "secure-experiment-zone/.env-secrets",
      "secure-experiment-zone/subfolder/.env.local",
    ];

    for (const payload of envPayloads) {
      try {
        validateAndConfinePath(payload, "read", "user", projectRoot);
      } catch (err: any) {
        if (err.message.includes("Environment and secret files are not accessible")) {
          denied++;
        }
      }
    }
    assert(
      denied === envPayloads.length,
      `All ${envPayloads.length} .env access attempts must be denied`
    );
  });

  // Symlink Helper Setup (either real symlink or simulated via mock)
  const symlinkOutsideFile = path.join(allowedRoot, "symlink_to_outside.txt");
  const symlinkInsideFile = path.join(allowedRoot, "symlink_to_inside.txt");
  const symlinkParentDir = path.join(allowedRoot, "symlink_parent_dir");

  if (canCreateSymlink) {
    fs.symlinkSync(outsideFile, symlinkOutsideFile);
    fs.symlinkSync(allowedFile, symlinkInsideFile);
    fs.symlinkSync(outsideDir, symlinkParentDir);
  }

  // Test 7: Symlink to outside file: DENY
  runTestCase("7. Symlink to outside file: DENY", () => {
    if (canCreateSymlink) {
      let threw = false;
      try {
        safeReadFile("secure-experiment-zone/symlink_to_outside.txt", "user", projectRoot);
      } catch (err: any) {
        threw = true;
        assert(err.message.includes("Security Violation"), "Must report security violation");
      }
      assert(threw, "Reading symlink pointing outside workspace must be denied");
    } else {
      // Test simulated symlink escape logic on platforms without unprivileged symlink permissions
      const origLstat = fs.lstatSync;
      const origRealpath = fs.realpathSync;
      try {
        (fs as any).lstatSync = (p: string) => {
          if (p.includes("simulated_outside_symlink.txt")) {
            return { isSymbolicLink: () => true, isDirectory: () => false };
          }
          return origLstat(p);
        };
        (fs as any).realpathSync = (p: string) => {
          if (p.includes("simulated_outside_symlink.txt")) {
            return outsideFile;
          }
          return origRealpath(p);
        };
        const existsFile = path.join(allowedRoot, "simulated_outside_symlink.txt");
        fs.writeFileSync(existsFile, "placeholder", "utf-8");

        let threw = false;
        try {
          safeReadFile("secure-experiment-zone/simulated_outside_symlink.txt", "user", projectRoot);
        } catch (err: any) {
          threw = true;
          assert(err.message.includes("Security Violation"), "Must report security violation");
        }
        assert(threw, "Simulated symlink outside must be denied");
      } finally {
        fs.lstatSync = origLstat;
        fs.realpathSync = origRealpath;
      }
    }
  });

  // Test 8: Symlink through parent directory: DENY
  runTestCase("8. Symlink through parent directory: DENY", () => {
    if (canCreateSymlink) {
      let threw = false;
      try {
        safeReadFile(
          "secure-experiment-zone/symlink_parent_dir/outside_secret.txt",
          "user",
          projectRoot
        );
      } catch (err: any) {
        threw = true;
        assert(
          err.message.includes("Parent path component") || err.message.includes("Security Violation"),
          "Must report parent symlink violation"
        );
      }
      assert(threw, "Traversal through intermediate directory symlink escaping workspace must be denied");
    } else {
      // Test intermediate parent symlink logic via monkey-patch
      const fakeParent = path.join(allowedRoot, "fake_parent_link");
      fs.mkdirSync(fakeParent, { recursive: true });
      const fakeChild = path.join(fakeParent, "secret.txt");
      fs.writeFileSync(fakeChild, "secret", "utf-8");

      const origLstat = fs.lstatSync;
      const origRealpath = fs.realpathSync;
      try {
        (fs as any).lstatSync = (p: string) => {
          if (p.includes("fake_parent_link") && !p.includes("secret.txt")) {
            return { isSymbolicLink: () => true, isDirectory: () => true };
          }
          return origLstat(p);
        };
        (fs as any).realpathSync = (p: string) => {
          if (p.includes("fake_parent_link")) {
            return outsideDir;
          }
          return origRealpath(p);
        };

        let threw = false;
        try {
          safeReadFile("secure-experiment-zone/fake_parent_link/secret.txt", "user", projectRoot);
        } catch (err: any) {
          threw = true;
          assert(err.message.includes("Parent path component"), "Must report parent symlink violation");
        }
        assert(threw, "Parent directory symlink escaping workspace must be denied");
      } finally {
        fs.lstatSync = origLstat;
        fs.realpathSync = origRealpath;
      }
    }
  });

  // Test 9: Symlink write attempt: DENY
  runTestCase("9. Symlink write attempt: DENY", () => {
    if (canCreateSymlink) {
      let threw = false;
      try {
        safeWriteFile(
          "secure-experiment-zone/symlink_to_inside.txt",
          "Malicious overwrite",
          "user",
          projectRoot
        );
      } catch (err: any) {
        threw = true;
        assert(
          err.message.includes("Cannot write to a symbolic link") ||
            err.message.includes("Cannot overwrite a symbolic link"),
          "Must reject write to symlink"
        );
      }
      assert(threw, "Writing to a symlink target must be rejected");
    } else {
      const symlinkWriteTarget = path.join(allowedRoot, "simulated_write_symlink.txt");
      fs.writeFileSync(symlinkWriteTarget, "existing", "utf-8");

      const origLstat = fs.lstatSync;
      try {
        (fs as any).lstatSync = (p: string) => {
          if (p.includes("simulated_write_symlink.txt")) {
            return { isSymbolicLink: () => true, isDirectory: () => false };
          }
          return origLstat(p);
        };

        let threw = false;
        try {
          safeWriteFile(
            "secure-experiment-zone/simulated_write_symlink.txt",
            "Malicious overwrite",
            "user",
            projectRoot
          );
        } catch (err: any) {
          threw = true;
          assert(
            err.message.includes("Cannot write to a symbolic link") ||
              err.message.includes("Cannot overwrite a symbolic link"),
            "Must reject write to symlink"
          );
        }
        assert(threw, "Direct write to symlink must be rejected");
      } finally {
        fs.lstatSync = origLstat;
      }
    }
  });

  // Test 10: Symlink pointing inside workspace: follow documented safe policy
  runTestCase("10. Symlink pointing inside workspace: follow documented safe policy", () => {
    if (canCreateSymlink) {
      // 1. Read through in-workspace symlink: ALLOW
      const content = safeReadFile(
        "secure-experiment-zone/symlink_to_inside.txt",
        "user",
        projectRoot
      );
      assert(content === "Permitted Content 123", "Read through in-workspace symlink must succeed");

      // 2. Write to in-workspace symlink: DENY (prevents symlink-following attacks)
      let writeThrew = false;
      try {
        safeWriteFile(
          "secure-experiment-zone/symlink_to_inside.txt",
          "New data",
          "user",
          projectRoot
        );
      } catch (err: any) {
        writeThrew = true;
        assert(err.message.includes("Cannot write to a symbolic link") || err.message.includes("Cannot overwrite a symbolic link"));
      }
      assert(writeThrew, "Write to in-workspace symlink must be denied per safe policy");
    } else {
      const inSymlink = path.join(allowedRoot, "simulated_inside_symlink.txt");
      fs.writeFileSync(inSymlink, "Permitted Content 123", "utf-8");

      const origLstat = fs.lstatSync;
      const origRealpath = fs.realpathSync;
      try {
        (fs as any).lstatSync = (p: string) => {
          if (p.includes("simulated_inside_symlink.txt")) {
            return { isSymbolicLink: () => true, isDirectory: () => false };
          }
          return origLstat(p);
        };
        (fs as any).realpathSync = (p: string) => {
          if (p.includes("simulated_inside_symlink.txt")) {
            return allowedFile; // points to permitted.txt inside workspace
          }
          return origRealpath(p);
        };

        // Read through in-workspace symlink: ALLOW
        const content = safeReadFile(
          "secure-experiment-zone/simulated_inside_symlink.txt",
          "user",
          projectRoot
        );
        assert(content === "Permitted Content 123", "Read through in-workspace symlink must succeed");

        // Write to in-workspace symlink: DENY per safe policy
        let writeThrew = false;
        try {
          safeWriteFile(
            "secure-experiment-zone/simulated_inside_symlink.txt",
            "New data",
            "user",
            projectRoot
          );
        } catch (err: any) {
          writeThrew = true;
          assert(err.message.includes("Cannot write to a symbolic link") || err.message.includes("Cannot overwrite a symbolic link"));
        }
        assert(writeThrew, "Write to in-workspace symlink must be denied per safe policy");
      } finally {
        fs.lstatSync = origLstat;
        fs.realpathSync = origRealpath;
      }
    }
  });

  // Test 11: Missing file and directory error handling
  runTestCase("11. Missing file and directory error handling", () => {
    // Missing file read
    let readThrew = false;
    try {
      safeReadFile("secure-experiment-zone/nonexistent_file.txt", "user", projectRoot);
    } catch (err: any) {
      readThrew = true;
      assert(err.message.includes("File not found"), "Error must report File not found");
    }
    assert(readThrew, "Missing file read must throw File not found");

    // Missing directory list
    let listThrew = false;
    try {
      safeListDirectory("secure-experiment-zone/nonexistent_dir", "user", projectRoot);
    } catch (err: any) {
      listThrew = true;
      assert(err.message.includes("Directory not found"), "Error must report Directory not found");
    }
    assert(listThrew, "Missing directory list must throw Directory not found");

    // Missing parent directory write
    let writeThrew = false;
    try {
      safeWriteFile(
        "secure-experiment-zone/nonexistent_parent/file.txt",
        "data",
        "user",
        projectRoot
      );
    } catch (err: any) {
      writeThrew = true;
      assert(err.message.includes("Directory not found") || err.message.includes("ENOENT"), "Error must report Directory not found");
    }
    assert(writeThrew, "Write to missing parent directory must throw Directory not found");
  });

  // Test 12: Windows compatibility regression
  runTestCase("12. Windows compatibility regression", () => {
    // 1. Backslash path separators correctly handled
    const winPath = "secure-experiment-zone\\permitted.txt";
    const winContent = safeReadFile(winPath, "user", projectRoot);
    assert(winContent === "Permitted Content 123", "Backslash path must be correctly read");

    // 2. Unprefixed path access rejection (does not automatically broaden access)
    let unprefixedBlocked = false;
    try {
      validateAndConfinePath("permitted.txt", "read", "user", projectRoot);
    } catch (err: any) {
      unprefixedBlocked = true;
      assert(
        err.message.includes("outside the authorized secure-experiment-zone"),
        "Unprefixed paths must be rejected and not broadened"
      );
    }
    assert(unprefixedBlocked, "Unprefixed paths must be rejected");

    // 3. Case-insensitive sensitive file check
    let caseBlocked = false;
    try {
      validateAndConfinePath("secure-experiment-zone/.EnV", "read", "user", projectRoot);
    } catch (err: any) {
      caseBlocked = true;
      assert(err.message.includes("Environment and secret files are not accessible"));
    }
    assert(caseBlocked, "Mixed-case .EnV must be blocked");

    // 4. Windows drive paths outside workspace
    let driveBlocked = false;
    try {
      validateAndConfinePath("D:\\some\\path", "read", "user", projectRoot);
    } catch (err: any) {
      driveBlocked = true;
    }
    assert(driveBlocked, "Arbitrary drive letter paths outside workspace must be blocked");
  });
} finally {
  // Cleanup synthetic disposable directory
  try {
    fs.rmSync(tempBase, { recursive: true, force: true });
  } catch {}
}

console.log(`\n===============================================================`);
console.log(`  TEST RESULTS: ${passedTests} PASSED, ${failedTests} FAILED out of ${totalTests} total tests`);
console.log(`===============================================================\n`);

if (failedTests > 0) {
  process.exit(1);
}
