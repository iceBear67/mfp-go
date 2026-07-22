package gateway

import "encoding/json"

// GatewayProfileNamespace is the archive namespace under which gateways track a
// player's last-known server.
const GatewayProfileNamespace = "mcfp:gateway_profile"

// GatewayProfile is the record stored at [GatewayProfileNamespace]. Both fields
// are optional; a nil LastJoinedAt or empty Server is omitted from the JSON.
type GatewayProfile struct {
	// LastJoinedAt is the UNIX time the player last joined a server.
	LastJoinedAt *int64 `json:"last_joined_at,omitempty"`
	// Server is the most recently connected server.
	Server string `json:"server,omitempty"`
}

// Marshal encodes the profile as JSON.
func (p GatewayProfile) Marshal() ([]byte, error) { return json.Marshal(p) }

// ParseGatewayProfile decodes a JSON gateway profile.
func ParseGatewayProfile(data []byte) (*GatewayProfile, error) {
	var p GatewayProfile
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	return &p, nil
}
