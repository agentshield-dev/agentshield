package aws

import (
	"testing"

	"github.com/agentshield-dev/agentshield/pkg/discovery"
	"github.com/agentshield-dev/agentshield/pkg/remediation"
)

func TestIsolationSettingsDescribeEveryModeThatSatisfiesIsolation(t *testing.T) {
	catalog, err := discovery.NewResourceSettingCatalog(ResourceSettings()...)
	if err != nil {
		t.Fatal(err)
	}
	settings := catalog.Describe("aws/ecs-service", map[string][]string{"aws/ecs-configured-isolation-mode": {"SHARED"}})
	for _, setting := range settings {
		if setting.Attribute != "aws/ecs-configured-isolation-mode" {
			continue
		}
		if setting.DefaultValue != "" {
			t.Fatalf("configured isolation default = %q", setting.DefaultValue)
		}
		satisfies := make(map[string]bool)
		for _, value := range setting.Values {
			for _, intent := range value.Satisfies {
				if intent == remediation.IntentWorkloadRequireIsolation {
					satisfies[value.Value] = true
				}
			}
		}
		if satisfies["SHARED"] || !satisfies["ISOLATED_SANDBOX"] || !satisfies["CONFIDENTIAL_SANDBOX"] {
			t.Fatalf("isolation satisfaction = %#v", satisfies)
		}
		return
	}
	t.Fatal("configured isolation setting is missing")
}
