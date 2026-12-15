package discovery

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/agentshield-dev/agentshield/pkg/remediation"
)

// ResourceSettingValue describes one known value of a projected resource field.
type ResourceSettingValue struct {
	Value       string               `json:"value"`
	Description string               `json:"description"`
	Satisfies   []remediation.Intent `json:"satisfies,omitempty"`
}

// ResourceSettingDefinition describes a provider field emitted by a plugin projection.
type ResourceSettingDefinition struct {
	PluginID      string                 `json:"pluginId"`
	ResourceKinds []string               `json:"resourceKinds"`
	Attribute     string                 `json:"attribute"`
	Description   string                 `json:"description"`
	DefaultValue  string                 `json:"defaultValue,omitempty"`
	Values        []ResourceSettingValue `json:"values,omitempty"`
}

// ResourceSetting is a definition joined with values observed on one pinned resource.
type ResourceSetting struct {
	PluginID       string                 `json:"pluginId"`
	Attribute      string                 `json:"attribute"`
	Description    string                 `json:"description"`
	DefaultValue   string                 `json:"defaultValue,omitempty"`
	ObservedValues []string               `json:"observedValues,omitempty"`
	Values         []ResourceSettingValue `json:"values,omitempty"`
}

// ResourceSettingCatalog indexes plugin-owned definitions by graph resource kind.
type ResourceSettingCatalog struct {
	byKind map[string][]ResourceSettingDefinition
}

// NewResourceSettingCatalog validates and indexes definitions.
func NewResourceSettingCatalog(definitions ...ResourceSettingDefinition) (*ResourceSettingCatalog, error) {
	catalog := &ResourceSettingCatalog{byKind: make(map[string][]ResourceSettingDefinition)}
	seen := make(map[[2]string]struct{})
	for _, definition := range definitions {
		if err := validateResourceSetting(definition); err != nil {
			return nil, err
		}
		definition.ResourceKinds = slices.Clone(definition.ResourceKinds)
		slices.Sort(definition.ResourceKinds)
		definition.ResourceKinds = slices.Compact(definition.ResourceKinds)
		definition.Values = cloneSettingValues(definition.Values)
		for _, kind := range definition.ResourceKinds {
			key := [2]string{kind, definition.Attribute}
			if _, exists := seen[key]; exists {
				return nil, fmt.Errorf("duplicate resource setting %s on %s", definition.Attribute, kind)
			}
			seen[key] = struct{}{}
			catalog.byKind[kind] = append(catalog.byKind[kind], definition)
		}
	}
	for kind := range catalog.byKind {
		slices.SortFunc(catalog.byKind[kind], func(left, right ResourceSettingDefinition) int {
			return strings.Compare(left.Attribute, right.Attribute)
		})
	}
	return catalog, nil
}

// Describe returns definitions for kind joined with the resource's observed values.
func (catalog *ResourceSettingCatalog) Describe(kind string, observed map[string][]string) []ResourceSetting {
	if catalog == nil {
		return nil
	}
	definitions := catalog.byKind[kind]
	result := make([]ResourceSetting, 0, len(definitions))
	for _, definition := range definitions {
		values := slices.Clone(observed[definition.Attribute])
		slices.Sort(values)
		values = slices.Compact(values)
		result = append(result, ResourceSetting{
			PluginID: definition.PluginID, Attribute: definition.Attribute, Description: definition.Description,
			DefaultValue: definition.DefaultValue, ObservedValues: values, Values: cloneSettingValues(definition.Values),
		})
	}
	return result
}

func validateResourceSetting(definition ResourceSettingDefinition) error {
	if strings.TrimSpace(definition.PluginID) == "" || strings.TrimSpace(definition.Attribute) == "" || strings.TrimSpace(definition.Description) == "" || len(definition.ResourceKinds) == 0 {
		return errors.New("resource setting requires plugin, resource kinds, attribute, and description")
	}
	if !strings.HasPrefix(definition.Attribute, definition.PluginID+"/") {
		return fmt.Errorf("resource setting %q is not owned by plugin %q", definition.Attribute, definition.PluginID)
	}
	for _, kind := range definition.ResourceKinds {
		if strings.TrimSpace(kind) != kind || !strings.Contains(kind, "/") {
			return fmt.Errorf("resource setting has invalid resource kind %q", kind)
		}
	}
	seenValues := make(map[string]struct{}, len(definition.Values))
	defaultKnown := definition.DefaultValue == ""
	for _, value := range definition.Values {
		if strings.TrimSpace(value.Value) == "" || strings.TrimSpace(value.Description) == "" {
			return fmt.Errorf("resource setting %q has an incomplete value", definition.Attribute)
		}
		if _, exists := seenValues[value.Value]; exists {
			return fmt.Errorf("resource setting %q has duplicate value %q", definition.Attribute, value.Value)
		}
		seenValues[value.Value] = struct{}{}
		defaultKnown = defaultKnown || value.Value == definition.DefaultValue
		seenIntents := make(map[remediation.Intent]struct{}, len(value.Satisfies))
		for _, intent := range value.Satisfies {
			if !intent.Valid() {
				return fmt.Errorf("resource setting %q has unsupported intent %q", definition.Attribute, intent)
			}
			if _, exists := seenIntents[intent]; exists {
				return fmt.Errorf("resource setting %q value %q repeats intent %q", definition.Attribute, value.Value, intent)
			}
			seenIntents[intent] = struct{}{}
		}
	}
	if !defaultKnown {
		return fmt.Errorf("resource setting %q default %q is not a known value", definition.Attribute, definition.DefaultValue)
	}
	return nil
}

func cloneSettingValues(values []ResourceSettingValue) []ResourceSettingValue {
	result := slices.Clone(values)
	for index := range result {
		result[index].Satisfies = slices.Clone(result[index].Satisfies)
	}
	return result
}
