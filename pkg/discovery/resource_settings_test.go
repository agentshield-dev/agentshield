package discovery

import (
	"reflect"
	"testing"

	"github.com/agentshield-dev/agentshield/pkg/remediation"
)

func TestResourceSettingCatalogDescribesObservedValues(t *testing.T) {
	catalog, err := NewResourceSettingCatalog(ResourceSettingDefinition{
		PluginID: "test", ResourceKinds: []string{"test/workload"}, Attribute: "test/isolation",
		Description: "Workload isolation mode.", DefaultValue: "shared",
		Values: []ResourceSettingValue{
			{Value: "shared", Description: "No workload isolation."},
			{Value: "sandbox", Description: "Workload isolation.", Satisfies: []remediation.Intent{remediation.IntentWorkloadRequireIsolation}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := catalog.Describe("test/workload", map[string][]string{"test/isolation": {"sandbox", "shared", "sandbox"}})
	if len(got) != 1 || !reflect.DeepEqual(got[0].ObservedValues, []string{"sandbox", "shared"}) || got[0].DefaultValue != "shared" {
		t.Fatalf("described settings = %#v", got)
	}
}

func TestResourceSettingCatalogRejectsDuplicateFields(t *testing.T) {
	definition := ResourceSettingDefinition{PluginID: "test", ResourceKinds: []string{"test/workload"}, Attribute: "test/mode", Description: "Mode."}
	if _, err := NewResourceSettingCatalog(definition, definition); err == nil {
		t.Fatal("duplicate resource setting was accepted")
	}
}
