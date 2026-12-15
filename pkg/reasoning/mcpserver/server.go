package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/agentshield-dev/agentshield/pkg/discovery"
	"github.com/agentshield-dev/agentshield/pkg/graph"
	"github.com/agentshield-dev/agentshield/pkg/reasoning"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// QueryInput is the argument schema shared by single-template tools.
type QueryInput struct {
	AnchorIDs []string `json:"anchorIds" jsonschema:"resource IDs supplied by the analysis packet"`
}

// GraphPathInput is the argument schema for find_graph_paths, the multi-hop
// traversal tool.
type GraphPathInput struct {
	AnchorIDs  []string          `json:"anchorIds" jsonschema:"resource IDs supplied by the analysis packet"`
	Predicates []graph.Predicate `json:"predicates,omitempty" jsonschema:"optional relationship allowlist; the default includes every registered predicate except runs-on"`
}

// ResourceSettingsInput selects resources whose projected setting semantics are requested.
type ResourceSettingsInput struct {
	ResourceIDs []string `json:"resourceIds" jsonschema:"resource IDs from the pinned graph"`
}

// ResourceSettingsResult describes settings for resources in one immutable graph revision.
type ResourceSettingsResult struct {
	Token     reasoning.AnalysisToken `json:"token"`
	Resources []ResourceSettings      `json:"resources"`
	Closure   string                  `json:"closure"`
	Truncated map[string]int          `json:"truncated,omitempty"`
}

// ResourceSettings joins one resource's observed state with plugin definitions.
type ResourceSettings struct {
	ResourceID string                      `json:"resourceId"`
	Kind       string                      `json:"kind"`
	Settings   []discovery.ResourceSetting `json:"settings"`
}

// New returns an MCP server whose tools all query provider.
func New(provider *reasoning.ContextProvider) *mcp.Server {
	return newServer(provider, nil)
}

// NewWithResourceSettings adds plugin-owned setting descriptions to the graph tools.
func NewWithResourceSettings(provider *reasoning.ContextProvider, catalog *discovery.ResourceSettingCatalog) *mcp.Server {
	return newServer(provider, catalog)
}

func newServer(provider *reasoning.ContextProvider, catalog *discovery.ResourceSettingCatalog) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "agentshield-graph", Version: "v1alpha1"}, nil)
	addContextTool(server, provider, "get_resource_state", "Return the pinned attributes and facets for supplied resources without traversing to neighbors.", reasoning.TemplateResourceState)
	addContextTool(server, provider, "get_security_neighborhood", "Return a bounded one-hop security neighborhood for supplied resource anchors.", reasoning.TemplateSecurityNeighborhood)
	addContextTool(server, provider, "get_telemetry_chain", "Return bounded runtime observations connected to supplied resource anchors.", reasoning.TemplateTelemetryChain)
	addContextTool(server, provider, "get_governance_posture", "Return bounded governance relationships and facets connected to supplied resource anchors without inferring policy effect.", reasoning.TemplateGovernancePosture)
	addGraphPathTool(server, provider)
	addContextTool(server, provider, "get_incident_timeline", "Return bounded ordered runtime observations for supplied resource anchors across the current incident.", reasoning.TemplateIncidentTimeline)
	addContextTool(server, provider, "get_behavior_baseline", "Return bounded previously observed communication behavior for supplied resource anchors.", reasoning.TemplateBehaviorBaseline)
	if catalog != nil {
		addResourceSettingsTool(server, provider, catalog)
	}
	return server
}

func addResourceSettingsTool(server *mcp.Server, provider *reasoning.ContextProvider, catalog *discovery.ResourceSettingCatalog) {
	mcp.AddTool(server, &mcp.Tool{Name: "describe_resource_settings", Description: "Describe plugin-projected resource fields, their known values and defaults, and the existing AgentShield remediation intents each value satisfies. An unknown value establishes no listed intent."}, func(_ context.Context, _ *mcp.CallToolRequest, input ResourceSettingsInput) (*mcp.CallToolResult, ResourceSettingsResult, error) {
		state, err := provider.Query(reasoning.ContextQuery{Token: provider.Token(), Template: reasoning.TemplateResourceState, AnchorIDs: input.ResourceIDs})
		if err != nil {
			return nil, ResourceSettingsResult{}, err
		}
		result := ResourceSettingsResult{Token: provider.Token(), Resources: make([]ResourceSettings, 0, len(state.Resources)), Closure: state.Closure, Truncated: state.Truncated}
		for _, resource := range state.Resources {
			observed := make(map[string][]string)
			for key, value := range resource.Attributes {
				observed[key] = append(observed[key], value)
			}
			for _, facet := range state.Facets {
				if facet.ResourceID != resource.ID {
					continue
				}
				for key, value := range facet.Attributes {
					observed[key] = append(observed[key], value)
				}
			}
			result.Resources = append(result.Resources, ResourceSettings{ResourceID: resource.ID, Kind: resource.Kind, Settings: catalog.Describe(resource.Kind, observed)})
		}
		return nil, result, nil
	})
}

// addGraphPathTool registers the multi-hop traversal. It returns the subgraph
// reachable within the provider's path depth, not individual paths; the name is
// kept because the reasoning runtime calls it by name and recorded model
// transcripts and replayed packets refer to it.
func addGraphPathTool(server *mcp.Server, provider *reasoning.ContextProvider) {
	mcp.AddTool(server, &mcp.Tool{Name: "find_graph_paths", Description: "Return the bounded multi-hop subgraph (resources, relationships, and facets) reachable from supplied resource anchors within a fixed hop limit. It does not enumerate individual paths. By default traversal follows every predicate except runs-on; pass predicates to use an explicit allowlist."}, func(_ context.Context, _ *mcp.CallToolRequest, input GraphPathInput) (*mcp.CallToolResult, reasoning.ContextResult, error) {
		result, err := provider.Query(reasoning.ContextQuery{Token: provider.Token(), Template: reasoning.TemplateGraphPath, AnchorIDs: input.AnchorIDs, Predicates: input.Predicates})
		return nil, result, err
	})
}

// ServeStdio serves provider's tools over stdin and stdout until the session
// ends.
func ServeStdio(ctx context.Context, provider *reasoning.ContextProvider) error {
	session, err := New(provider).Connect(ctx, &mcp.StdioTransport{}, nil)
	if err != nil {
		return err
	}
	return session.Wait()
}

// NewHTTPHandler exposes the MCP server using the streamable HTTP transport.
// The caller must bind it to a loopback or otherwise authenticated listener:
// the pinned packet may contain sensitive graph and telemetry context.
func NewHTTPHandler(provider *reasoning.ContextProvider) http.Handler {
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return New(provider)
	}, nil)
}

// ConnectInMemory starts a server for provider on an in-process transport and
// returns a connected client session. The returned close function stops the
// server and closes the session; callers must call it.
func ConnectInMemory(ctx context.Context, provider *reasoning.ContextProvider) (*mcp.ClientSession, func() error, error) {
	return connectInMemory(ctx, New(provider))
}

// ConnectInMemoryWithResourceSettings starts a graph server with setting descriptions.
func ConnectInMemoryWithResourceSettings(ctx context.Context, provider *reasoning.ContextProvider, catalog *discovery.ResourceSettingCatalog) (*mcp.ClientSession, func() error, error) {
	return connectInMemory(ctx, NewWithResourceSettings(provider, catalog))
}

func connectInMemory(ctx context.Context, server *mcp.Server) (*mcp.ClientSession, func() error, error) {
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	serverCtx, cancel := context.WithCancel(ctx)
	connected := make(chan error, 1)
	go func() {
		_, err := server.Connect(serverCtx, serverTransport, nil)
		connected <- err
	}()
	client := mcp.NewClient(&mcp.Implementation{Name: "agentshield-reasoning", Version: "v1alpha1"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		cancel()
		return nil, nil, fmt.Errorf("connect MCP client: %w", err)
	}
	if err := <-connected; err != nil {
		cancel()
		_ = session.Close()
		return nil, nil, fmt.Errorf("connect MCP server: %w", err)
	}
	closeSession := func() error {
		cancel()
		return session.Close()
	}
	return session, closeSession, nil
}

// StructuredTools exposes an MCP session to the tool-only model loop.
func StructuredTools(ctx context.Context, session *mcp.ClientSession) ([]reasoning.StructuredTool, error) {
	listed, err := session.ListTools(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("list MCP tools: %w", err)
	}
	result := make([]reasoning.StructuredTool, 0, len(listed.Tools))
	for _, listedTool := range listed.Tools {
		tool := listedTool
		encodedSchema, err := json.Marshal(tool.InputSchema)
		if err != nil {
			return nil, fmt.Errorf("encode MCP tool %s schema: %w", tool.Name, err)
		}
		var schema map[string]any
		if err := json.Unmarshal(encodedSchema, &schema); err != nil {
			return nil, fmt.Errorf("decode MCP tool %s schema: %w", tool.Name, err)
		}
		result = append(result, reasoning.StructuredTool{Name: tool.Name, Description: tool.Description, InputSchema: schema, Execute: func(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
			var values map[string]any
			decoder := json.NewDecoder(bytes.NewReader(arguments))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&values); err != nil {
				return nil, err
			}
			if err := decoder.Decode(new(any)); err != io.EOF {
				return nil, errors.New("tool arguments must contain one JSON object")
			}
			called, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool.Name, Arguments: values})
			if err != nil {
				return nil, err
			}
			if called.IsError {
				encoded, _ := json.Marshal(called.Content)
				return nil, errors.New(string(encoded))
			}
			return json.Marshal(called.StructuredContent)
		}})
	}
	return result, nil
}

func addContextTool(server *mcp.Server, provider *reasoning.ContextProvider, name, description, template string) {
	mcp.AddTool(server, &mcp.Tool{Name: name, Description: description}, func(_ context.Context, _ *mcp.CallToolRequest, input QueryInput) (*mcp.CallToolResult, reasoning.ContextResult, error) {
		result, err := provider.Query(reasoning.ContextQuery{Token: provider.Token(), Template: template, AnchorIDs: input.AnchorIDs})
		return nil, result, err
	})
}
