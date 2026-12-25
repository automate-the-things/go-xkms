//go:build fips

package fipstest

// suitesCompiledOut reports that this binary was built with the fips tag,
// which leaves the non-approved suites out whatever GODEBUG says.
const suitesCompiledOut = true
