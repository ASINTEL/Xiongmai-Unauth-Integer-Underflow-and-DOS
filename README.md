# Xiongmai uc-httpd — Unauthenticated Integer Underflow and Remote Denial of Service (this works on basically all xiongmai firmware) 

## Vulnerability Overview

| Attribute | Details |
|---|---|
| Severity | **CRITICAL (Provisional)** |
| Vendor | Xiongmai |
| Affected Component | `uc-httpd` |
| Vulnerability Type | Integer Underflow / Memory Corruption (Suspected) |
| Attack Vector | Network |
| Authentication Required | None |
| User Interaction | None for direct requests |
| Primary Impact | Availability |
| CWE-191 | Integer Underflow (Candidate) |
| CWE-787 | Out-of-bounds Write (Candidate) |

## Description

A suspected integer underflow vulnerability exists within the credential-parsing logic of the Xiongmai `uc-httpd` embedded HTTP daemon.

The vulnerability appears to originate from insufficient validation of pointer arithmetic when processing credential-related parameters within incoming HTTP requests.

A malformed, unauthenticated HTTP request may cause an invalid length calculation, potentially resulting in an unsafe memory operation and subsequent termination of the HTTP daemon.

Successful exploitation may result in remote denial of service without requiring valid credentials or an authenticated session.

## Root Cause

Preliminary analysis indicates that the HTTP request parser performs arithmetic on pointers associated with credential parameters without adequately validating their relative positions.

The resulting negative length may be converted into an unsigned size value and passed to `strncpy()`, potentially causing an out-of-bounds memory operation.

The precise memory-corruption behavior requires further validation through firmware analysis and runtime debugging.

## Proof of Concept

The Python proof of concept evaluates the vulnerability and monitors the HTTP daemon's recovery behavior.

The script performs the following operations:

1. Establishes baseline HTTP service availability.
2. Submits a malformed, unauthenticated HTTP request.
3. Records the immediate HTTP response.
4. Monitors subsequent service availability.
5. Determines whether the service remains responsive, becomes unavailable, or subsequently recovers.

The PoC includes configurable network timeouts and service-monitoring intervals.

## Result Classification

| Result | Interpretation |
|---|---|
| `ALIVE` | HTTP service returned a non-empty response body. |
| `DEAD` | HTTP communication failed without a response. |
| `EMPTY` | HTTP response contained no body. |
| `CRASHED, recovered` | Service interruption followed by recovery. |
| `CRASHED, still down` | Service remained unavailable during the observation period. |
| `daemon survived` | No service interruption was detected. |

## Security Impact

Potential consequences include:

- Unauthenticated remote denial of service.
- Memory corruption within the embedded HTTP daemon.
- Loss of access to the device management interface.
- Disruption of remote administration.
- Repeated service interruptions.
- Potential impact on security-sensitive surveillance infrastructure.

Additional exploitation primitives, including remote code execution, have not been established.

## Severity Assessment

**CRITICAL — Provisional**

The proposed severity is based on the network-accessible, unauthenticated nature of the suspected memory-safety vulnerability and its potential impact on embedded surveillance equipment.

The final severity classification is dependent on confirmation of the underlying memory corruption, affected firmware versions, and demonstrated security impact.

## Requirements

- Python 3
- Network connectivity to an authorized test device
- Access to the affected HTTP service

The proof of concept uses Python's standard library and requires no external dependencies.

## Recommended Remediation

- Validate pointer ordering before performing subtraction.
- Reject negative or otherwise invalid length calculations.
- Enforce destination buffer boundaries.
- Correct unsafe string-copy operations.
- Implement strict HTTP parameter parsing.
- Introduce regression tests for malformed requests.
- Apply appropriate firmware security updates.

## Disclaimer

This proof of concept is intended exclusively for legitimate security research, responsible vulnerability disclosure, and authorized testing.

Testing may cause service interruptions or unexpected device behavior.
