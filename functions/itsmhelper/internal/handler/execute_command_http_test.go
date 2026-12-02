package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"itsmhelper/internal/storage"

	fdk "github.com/CrowdStrike/foundry-fn-go"
	"github.com/CrowdStrike/foundry-fn-go/fdktest"
	"github.com/crowdstrike/gofalcon/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/custom_storage"
)

// executeCommandRequest is the subset of the /plugins/entities/execute/v1 body these tests inspect.
type executeCommandRequest struct {
	Resources []struct {
		DefinitionID string `json:"definition_id"`
		OperationID  string `json:"operation_id"`
		ConfigID     string `json:"config_id"`
		Request      struct {
			JSON map[string]any `json:"json"`
		} `json:"request"`
	} `json:"resources"`
}

// newExecuteCommandServer returns a fake Falcon API that answers plugin executions with the given
// ServiceNow sys_id. It records the Content-Type and decoded body of the last request it received.
func newExecuteCommandServer(t *testing.T, sysID string) (*httptest.Server, *string, *executeCommandRequest) {
	t.Helper()
	var contentType string
	var body executeCommandRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/plugins/entities/execute/v1" {
			http.NotFound(w, r)
			return
		}
		contentType = r.Header.Get("Content-Type")
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "request body is not JSON: "+err.Error(), http.StatusUnsupportedMediaType)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"resources":[{"status_code":201,"response_body":{"result":{"sys_id":%q,"sys_class_name":"incident"}}}]}`, sysID)
	}))
	t.Cleanup(srv.Close)
	return srv, &contentType, &body
}

// plainHTTPTransport sends gofalcon's requests to the httptest server over plain HTTP.
type plainHTTPTransport struct{ next http.RoundTripper }

func (p plainHTTPTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r.URL.Scheme = "http"
	return p.next.RoundTrip(r)
}

// realClientBuilder builds a real gofalcon client against srv, with an in-memory mapping store
// where no entity has a ticket yet.
func realClientBuilder(srv *httptest.Server, store *storage.MockStorageService) FalconClientBuilder {
	return func(token string, _ *slog.Logger) (*client.CrowdStrikeAPISpecification, string, error) {
		c, err := falcon.NewClient(&falcon.ApiConfig{
			AccessToken:        token,
			HostOverride:       srv.Listener.Addr().String(),
			Context:            context.Background(),
			TransportDecorator: func(rt http.RoundTripper) http.RoundTripper { return plainHTTPTransport{rt} },
		})
		if err != nil {
			return nil, "", err
		}
		c.CustomStorage = store
		return c, "us-1", nil
	}
}

func emptyMappingStore() *storage.MockStorageService {
	return &storage.MockStorageService{
		GetObjectFunc: func(*custom_storage.GetObjectParams, io.Writer, ...custom_storage.ClientOption) (*custom_storage.GetObjectOK, error) {
			return nil, fmt.Errorf("[GET /customobjects/v1/collections/{collection_name}/objects/{object_key}] GetObject (status 404)")
		},
		PutObjectFunc: func(*custom_storage.PutObjectParams, ...custom_storage.ClientOption) (*custom_storage.PutObjectOK, error) {
			return &custom_storage.PutObjectOK{}, nil
		},
	}
}

// TestCreateIncidentSendsJSONToFalconAPI runs the create handlers with a real gofalcon client, so it
// catches request-encoding problems that the mocked API integrations client in handlers_test.go can't.
func TestCreateIncidentSendsJSONToFalconAPI(t *testing.T) {
	tests := []struct {
		name        string
		call        func(h *Handler, req fdk.RequestOf[CreateIncidentRequest]) fdk.Response
		operationID string
	}{
		{
			name: "incident",
			call: func(h *Handler, req fdk.RequestOf[CreateIncidentRequest]) fdk.Response {
				return h.HandleCreateIncident(context.Background(), req, fdk.WorkflowCtx{})
			},
			operationID: "create_incident",
		},
		{
			name: "SIR incident",
			call: func(h *Handler, req fdk.RequestOf[CreateIncidentRequest]) fdk.Response {
				return h.HandleCreateSIRIncident(context.Background(), req, fdk.WorkflowCtx{})
			},
			operationID: "create_sn_si_incident",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, contentType, body := newExecuteCommandServer(t, "abc123sysid")
			h := NewHandler(fdktest.NewLogger(t), realClientBuilder(srv, emptyMappingStore()))

			resp := tc.call(h, fdk.RequestOf[CreateIncidentRequest]{
				AccessToken: "test-token",
				Body: CreateIncidentRequest{
					ConfigID:         "config123",
					EntityID:         "entity123",
					ShortDescription: "Suspicious login",
				},
			})

			if len(resp.Errors) > 0 {
				t.Fatalf("handler returned errors: %v", resp.Errors)
			}
			if resp.Code != http.StatusCreated {
				t.Fatalf("status code = %d, want %d", resp.Code, http.StatusCreated)
			}
			if *contentType != "application/json" {
				t.Errorf("Content-Type sent to Falcon API = %q, want %q", *contentType, "application/json")
			}
			if len(body.Resources) != 1 {
				t.Fatalf("request resources = %d, want 1", len(body.Resources))
			}
			r := body.Resources[0]
			if r.DefinitionID != "servicenow-foundry" || r.OperationID != tc.operationID || r.ConfigID != "config123" {
				t.Errorf("command = %s/%s/%s, want servicenow-foundry/%s/config123", r.DefinitionID, r.OperationID, r.ConfigID, tc.operationID)
			}
			if got := r.Request.JSON["short_description"]; got != "Suspicious login" {
				t.Errorf("short_description = %v, want %q", got, "Suspicious login")
			}

			got, err := json.Marshal(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			var out CreateIncidentResponse
			if err := json.Unmarshal(got, &out); err != nil {
				t.Fatal(err)
			}
			if out.TicketID != "abc123sysid" || out.Exists {
				t.Errorf("response = %+v, want ticket_id abc123sysid and exists false", out)
			}
		})
	}
}
