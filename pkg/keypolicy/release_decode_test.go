// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package keypolicy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A policy stored before launch measurements became bare digests holds
// them as {name, digest} objects under the same key. It still loads, and
// keeps the digests.
func TestReleaseCondition_DecodesOldLaunchMeasurements(t *testing.T) {
	var p Policy
	require.NoError(t, json.Unmarshal([]byte(`{"version":3,"max_usage_count":7,"release":{`+
		`"platform_classes":["tpm"],"reference_values":["golden"],`+
		`"launch_measurements":[{"name":"launch","digest":"qrvM"},{"name":"initrd","digest":"AQID"}],`+
		`"max_evidence_age_seconds":300}}`), &p), "the whole policy record loads")
	require.NotNil(t, p.Release)
	assert.Equal(t, uint64(7), p.MaxUsageCount)
	assert.Equal(t, [][]byte{{0xaa, 0xbb, 0xcc}, {1, 2, 3}}, p.Release.LaunchMeasurements)
	assert.Equal(t, []string{"tpm"}, p.Release.PlatformClasses)
	assert.Equal(t, int64(300), p.Release.MaxEvidenceAgeSeconds)
	requireInvalidCondition(t, p.Release)

	// The same digests written as digests validate.
	rewritten := *p.Release
	rewritten.legacyLaunch = nil
	require.NoError(t, rewritten.Validate())
}

// Launch measurements stored in the old form that were invalid then stay
// invalid after they load, until they are changed.
func TestReleaseCondition_OldFormKeepsInvalid(t *testing.T) {
	for name, tc := range map[string]struct{ launch, age string }{
		"unnamed launch measurement": {launch: `[{"name":" ","digest":"qrvM"}]`, age: "300"},
		"repeated name":              {launch: `[{"name":"a","digest":"qrvM"},{"name":"a","digest":"AQID"}]`, age: "300"},
	} {
		t.Run(name, func(t *testing.T) {
			var c ReleaseCondition
			require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["golden"],`+
				`"launch_measurements":`+tc.launch+`,"max_evidence_age_seconds":`+tc.age+`}`), &c))
			var invalid *InvalidReleaseConditionError
			require.ErrorAs(t, c.Validate(), &invalid, "invalid when stored stays invalid")

			fixed := cloneRelease(&c)
			fixed.LaunchMeasurements = [][]byte{{1, 2, 3}}
			fixed.MaxEvidenceAgeSeconds = 60
			require.NoError(t, fixed.Validate(), "a changed condition is judged as it is now")
		})
	}
}

// The current form, bare base64 digests, decodes as it is written, and an
// absent or null list is no launch condition.
func TestReleaseCondition_DecodesLaunchMeasurements(t *testing.T) {
	c := validCondition()
	c.LaunchMeasurements = [][]byte{{0xaa, 0xbb, 0xcc}, {1, 2, 3}}
	enc, err := json.Marshal(c)
	require.NoError(t, err)
	var got ReleaseCondition
	require.NoError(t, json.Unmarshal(enc, &got))
	assert.Equal(t, *c, got)

	for _, doc := range []string{
		`{"platform_classes":["tpm"],"reference_values":["golden"]}`,
		`{"platform_classes":["tpm"],"reference_values":["golden"],"launch_measurements":null}`,
	} {
		var none ReleaseCondition
		require.NoError(t, json.Unmarshal([]byte(doc), &none), doc)
		assert.Nil(t, none.LaunchMeasurements, doc)
		assert.Equal(t, []string{"tpm"}, none.PlatformClasses, doc)
	}

	for _, bad := range []string{
		`{"launch_measurements":"qrvM"}`,
		`{"launch_measurements":[7]}`,
		`{"launch_measurements":[{"name":"launch","digest":7}]}`,
		`{"launch_measurements":["not base64!"]}`,
	} {
		var c ReleaseCondition
		assert.Error(t, json.Unmarshal([]byte(bad), &c), bad)
	}
}

// A release condition has no field that lets a policy exception through
// (section 5): a stored "allow_exceptions" is an unknown field, so the
// condition releases nothing, also after it is encoded and read again.
func TestReleaseCondition_HasNoExceptionSwitch(t *testing.T) {
	typ := reflect.TypeFor[ReleaseCondition]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		assert.NotContains(t, strings.ToLower(f.Name), "exception", "field %s", f.Name)
		assert.NotContains(t, strings.ToLower(f.Tag.Get("json")), "exception", "field %s", f.Name)
	}

	var c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"platform_classes":["tpm"],"reference_values":["golden"],"allow_exceptions":true}`), &c))
	enc, err := json.Marshal(&c)
	require.NoError(t, err)
	requireInvalidCondition(t, &c)
	var back ReleaseCondition
	require.NoError(t, json.Unmarshal(enc, &back))
	requireInvalidCondition(t, &back)
}

// A condition read with launch measurements in the old form is written back
// in that form while its digests stay; a changed list, or a stored old form
// that no longer decodes, is written in the current form.
func TestReleaseCondition_ChangedLegacyLaunchWritesCurrentForm(t *testing.T) {
	stored := `{"platform_classes":["tpm"],"reference_values":["golden"],` +
		`"launch_measurements":[{"name":"kernel","digest":"AQID"}],"max_evidence_age_seconds":60}`
	var c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(stored), &c))
	out, err := json.Marshal(&c)
	require.NoError(t, err)
	assert.Equal(t, stored, string(out), "an unchanged list keeps the stored form")

	changed := c
	changed.LaunchMeasurements = [][]byte{{4, 5, 6}}
	out, err = json.Marshal(&changed)
	require.NoError(t, err)
	assert.Contains(t, string(out), `"launch_measurements":["BAUG"]`)
	assert.NotContains(t, string(out), `"name"`)

	undecodable := c
	undecodable.legacyLaunch = json.RawMessage(`{"launch_measurements":[7]}`)
	out, err = json.Marshal(&undecodable)
	require.NoError(t, err)
	assert.Contains(t, string(out), `"launch_measurements":["AQID"]`)
}
