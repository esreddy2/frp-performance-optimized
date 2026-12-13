// Copyright 2026 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseNumberRangeAndPair(t *testing.T) {
	nums, err := parseNumberRange("1000-1002,2005")
	require.NoError(t, err)
	require.Equal(t, []int64{1000, 1001, 1002, 2005}, nums)

	_, err = parseNumberRange("bad-range")
	require.Error(t, err)

	pairs, err := parseNumberRangePair("8000-8002,9000", "18000-18002,19000")
	require.NoError(t, err)
	require.Equal(t, []NumberPair{
		{First: 8000, Second: 18000},
		{First: 8001, Second: 18001},
		{First: 8002, Second: 18002},
		{First: 9000, Second: 19000},
	}, pairs)

	_, err = parseNumberRangePair("8000-8002", "18000-18001")
	require.ErrorContains(t, err, "not in pairs")

	_, err = parseNumberRangePair("invalid", "18000")
	require.Error(t, err)

	_, err = parseNumberRangePair("8000", "invalid")
	require.Error(t, err)
}
