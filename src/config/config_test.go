package config

import (
	"fmt"
	"testing"

	"github.com/alecthomas/assert/v2"
	"go.yaml.in/yaml/v4"
)

func TestLoadConfiguration(t *testing.T) {
	configuration, err := LoadConfiguration("testdata/example.config.yaml")
	assert.NoError(t, err)

	hr, err := yaml.Dump(configuration)
	assert.NoError(t, err)
	fmt.Printf("%s", hr)
}
