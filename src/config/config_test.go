package config

import (
	"testing"

	"github.com/alecthomas/assert/v2"
	"github.com/matthewhartstonge/argon2"
	"go.yaml.in/yaml/v4"
)

func TestLoadConfiguration(t *testing.T) {
	configuration, err := LoadConfiguration("testdata/example.config.yaml")
	assert.NoError(t, err)

	_, err = yaml.Dump(configuration)
	assert.NoError(t, err)
}

func TestGenerateAPIKey(t *testing.T) {
	cleartext, hashed, err := GenerateRandomAPIKey()
	assert.NoError(t, err)

	assert.True(t, len(cleartext) > 0)
	assert.True(t, len(hashed) > 0)

	ok, err := argon2.VerifyEncoded([]byte(cleartext), []byte(hashed))
	assert.NoError(t, err)
	assert.True(t, ok)
}

func TestGetAPIKeyConfiguration(t *testing.T) {
	configuration, err := LoadConfiguration("testdata/example.config.yaml")
	assert.NoError(t, err)

	var tests = []struct {
		testName  string
		cleartext string
		wantName  string
		want      bool
	}{
		{"validAPIKey1", "TN336LTSIIOEQLRMFW3DIFXRMR", "foo", true},
		{"validAPIKey2", "UEQ377HMR2DK2HDDWL3KPNZ4JB", "foo2", true},
		{"validAPIKey3", "SBPYTETZQFZ2SNTNFXKVH3ZOJQ", "foo3", true},
		{"invalidAPIKey", "WXD4INIQIJL56PLPA7LKWAIH6F", "", false},
		{"hashIsInvalid", "$argon2id$v=19$m=65536,t=3,p=4$uJgNZI4WNj0+TMuc1dILxg$KHn1zzimzd0+1AYrwtwFS1fytfDo7MVmgZeMdXpumDA", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.testName, func(t *testing.T) {
			apiKeyConfig := configuration.GetAPIKeyConfiguration(tt.cleartext)
			if apiKeyConfig != nil {
				if !tt.want {
					t.Errorf("got [%v], but did NOT want any value", apiKeyConfig)
				}
				assert.Equal(t, tt.wantName, apiKeyConfig.Name)
			}
		})
	}

}
