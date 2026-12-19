/*
 * Copyright (c) 2024 Yunshan Networks
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package dbwriter

import (
	"reflect"
	"testing"
)

func TestInProcessProfileClone(t *testing.T) {
	p := AcquireInProcess()
	defer p.Release()

	p.Time = 1700000000
	p.AppService = "demo-svc"
	p.ProfileEventType = "off-cpu"
	p.ProfileValue = 2500000
	p.ProcessID = 1234
	p.TagNames = []string{LabelAppService, LabelLanguageType, "env"}
	p.TagValues = []string{"demo-svc", "eBPF", "prod"}

	c := p.Clone()
	defer c.Release()

	if c.Time != p.Time || c.AppService != p.AppService || c.ProfileEventType != p.ProfileEventType ||
		c.ProfileValue != p.ProfileValue || c.ProcessID != p.ProcessID {
		t.Fatalf("scalar fields mismatch: got %+v, want %+v", c, p)
	}
	if !reflect.DeepEqual(c.TagNames, p.TagNames) {
		t.Fatalf("TagNames mismatch: got %v, want %v", c.TagNames, p.TagNames)
	}
	if !reflect.DeepEqual(c.TagValues, p.TagValues) {
		t.Fatalf("TagValues mismatch: got %v, want %v", c.TagValues, p.TagValues)
	}

	// Verify TagNames and TagValues are deep copied
	c.TagNames[0] = "modified_name"
	c.TagValues[0] = "modified_value"
	if p.TagNames[0] != LabelAppService {
		t.Fatalf("mutating cloned TagNames affected original: got %q, want %q", p.TagNames[0], LabelAppService)
	}
	if p.TagValues[0] != "demo-svc" {
		t.Fatalf("mutating cloned TagValues affected original: got %q, want %q", p.TagValues[0], "demo-svc")
	}

	// Verify empty/nil tags clone cleanly without panicking
	empty := AcquireInProcess()
	defer empty.Release()
	empty.TagNames = nil
	empty.TagValues = nil

	emptyClone := empty.Clone()
	defer emptyClone.Release()
	if len(emptyClone.TagNames) != 0 {
		t.Fatalf("expected empty TagNames, got %v", emptyClone.TagNames)
	}
	if len(emptyClone.TagValues) != 0 {
		t.Fatalf("expected empty TagValues, got %v", emptyClone.TagValues)
	}
}
