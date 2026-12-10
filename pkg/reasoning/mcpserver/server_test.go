package mcpserver

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/agentshield-dev/agentshield/pkg/discovery"
	"github.com/agentshield-dev/agentshield/pkg/reasoning"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestStreamableHTTPServesMCPTools(t *testing.T) {
	provider, err := reasoning.NewContextProvider(reasoning.Packet{
		AnalysisID: "analysis", HydratedGraphRevision: 1, Resources: []reasoning.Resource{{ID: "anchor"}},
	}, reasoning.DefaultContextLimits())
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHTTPHandler(provider))
	t.Cleanup(server.Close)

	client := mcp.NewClient(&mcp.Implementation{Name: "test-http-client", Version: "v1"}, nil)
	session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: server.URL, HTTPClient: server.Client(), DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeSession(t, session) })
	tools, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 7 {
		t.Fatalf("tool count = %d, want 7", len(tools.Tools))
	}
}

func TestServerExposesBoundedContextTools(t *testing.T) {
	provider, err := reasoning.NewContextProvider(reasoning.Packet{
		AnalysisID: "analysis", HydratedGraphRevision: 1, Resources: []reasoning.Resource{{ID: "anchor"}},
	}, reasoning.DefaultContextLimits())
	if err != nil {
		t.Fatal(err)
	}
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	server := New(provider)
	serverConnected := make(chan error, 1)
	go func() {
		_, connectErr := server.Connect(context.Background(), serverTransport, nil)
		serverConnected <- connectErr
	}()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "v1"}, nil)
	session, err := client.Connect(context.Background(), clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeSession(t, session) })
	if err := <-serverConnected; err != nil {
		t.Fatal(err)
	}
	tools, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 7 {
		t.Fatalf("tool count = %d, want 7", len(tools.Tools))
	}
	for _, tool := range tools.Tools {
		if tool.Name != "find_graph_paths" {
			continue
		}
		encoded, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var schema struct {
			Required []string `json:"required"`
		}
		if err := json.Unmarshal(encoded, &schema); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(schema.Required, "predicates") {
			t.Fatalf("graph path schema requires optional predicates: %s", encoded)
		}
	}
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "get_security_neighborhood",
		Arguments: map[string]any{
			"anchorIds": []any{"anchor"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError || result.StructuredContent == nil {
		t.Fatalf("tool result = %#v", result)
	}
	result, err = session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "find_graph_paths",
		Arguments: map[string]any{
			"anchorIds": []any{"anchor"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError || result.StructuredContent == nil {
		t.Fatalf("graph path result = %#v", result)
	}
}

func TestResourceAuthoringServerDescribesPinnedSettings(t *testing.T) {
	provider, err := reasoning.NewContextProvider(reasoning.Packet{
		AnalysisID: "authoring", HydratedGraphRevision: 3,
		Resources: []reasoning.Resource{{ID: "target", Kind: "test/workload", Attributes: map[string]string{"test/mode": "sandbox"}}},
		Facets:    []reasoning.Facet{{ID: "a", ResourceID: "target", Kind: "test/facet"}, {ID: "b", ResourceID: "target", Kind: "test/facet"}},
	}, reasoning.ContextLimits{Resources: 50, Relationships: 100, Facets: 1, Telemetry: 50, IncidentEvents: 100, Baselines: 50, PathDepth: 4})
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := discovery.NewResourceSettingCatalog(discovery.ResourceSettingDefinition{
		PluginID: "test", ResourceKinds: []string{"test/workload"}, Attribute: "test/mode", Description: "Execution mode.",
		Values: []discovery.ResourceSettingValue{{Value: "sandbox", Description: "Isolated execution."}},
	})
	if err != nil {
		t.Fatal(err)
	}
	session, closeSession, err := ConnectInMemoryWithResourceSettings(context.Background(), provider, catalog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := closeSession(); err != nil {
			t.Errorf("close MCP session: %v", err)
		}
	})
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "describe_resource_settings", Arguments: map[string]any{"resourceIds": []any{"target"}}})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(result.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var described ResourceSettingsResult
	if err := json.Unmarshal(encoded, &described); err != nil {
		t.Fatal(err)
	}
	if len(described.Resources) != 1 || len(described.Resources[0].Settings) != 1 || described.Resources[0].Settings[0].ObservedValues[0] != "sandbox" {
		t.Fatalf("described settings = %#v", described)
	}
	if described.Closure != "truncated" || described.Truncated["facets"] != 1 {
		t.Fatalf("settings bounds = closure %q truncated %v", described.Closure, described.Truncated)
	}
}

func closeSession(t *testing.T, session *mcp.ClientSession) {
	t.Helper()
	if err := session.Close(); err != nil {
		t.Errorf("close client session: %v", err)
	}
}
