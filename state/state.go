package state

import (
	"encoding/json"
	"errors"
	"os"
	"time"
)

type State struct {
	DeviceID             string    `json:"device_id"`
	ProvisionedAt        time.Time `json:"provisioned_at"`
	PublicKeyFingerprint string    `json:"public_key_fingerprint"`
	ProvisionServerURL   string    `json:"provision_server_url"`
	ActivatedAt          time.Time `json:"activated_at,omitempty"`
	ActivationServerURL  string    `json:"activation_server_url,omitempty"`
}

func Load() (*State, error) {
	data, err := os.ReadFile("/opt/lms-agent/se/state.json")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func Save(s *State) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll("/opt/lms-agent/se", 0700); err != nil {
		return err
	}
	return os.WriteFile("/opt/lms-agent/se/state.json", data, 0600)
}

func IsProvisioned() (bool, error) {
	s, err := Load()
	if err != nil {
		return false, err
	}
	return s != nil, nil
}
