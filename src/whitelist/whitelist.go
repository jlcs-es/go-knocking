package whitelist

import (
	"encoding/binary"
	"fmt"
	"log"
	"net/netip"
	"time"

	bolt "go.etcd.io/bbolt"
)

type WhitelistVault struct {
	db *bolt.DB
}

var WHITELIST_BUCKET = []byte("whitelist")

func OpenVault(path string) (*WhitelistVault, error) {
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: 1 * time.Second})
	if err != nil {
		return nil, err
	}

	err = db.Update(func(tx *bolt.Tx) error {
		tx.CreateBucketIfNotExists(WHITELIST_BUCKET)
		return nil
	})
	if err != nil {
		return nil, err
	}

	return &WhitelistVault{
		db: db,
	}, nil
}

// Normalize the keys (IP or CIDR values) for our kv-storage
func normalizeIP(ipOrCIDR string) (string, error) {
	prefix, err1 := netip.ParsePrefix(ipOrCIDR)
	if err1 == nil {
		return prefix.String(), nil
	}
	address, err2 := netip.ParseAddr(ipOrCIDR)
	if err2 == nil {
		return address.String(), nil
	}
	return "", fmt.Errorf("failure normalizing IP or CIDR [%s]: %v ; %v", ipOrCIDR, err1, err2)
}

func (w *WhitelistVault) Close() error {
	log.Print("closing whitelist vault db file...")
	return w.db.Close()
}

func (w *WhitelistVault) InsertEntry(ipOrCIDR string, expirationTime int64) error {
	normalizedKey, err := normalizeIP(ipOrCIDR)
	if err != nil {
		return err
	}

	if isExpired(expirationTime, time.Now()) {
		return fmt.Errorf("failure inserting entry IP [%s], ExpirationTime [%v]: already expired", ipOrCIDR, expirationTime)
	}

	return w.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(WHITELIST_BUCKET)

		return b.Put([]byte(normalizedKey), timestampToByte(expirationTime))
	})
}

// Loop over all the entries in the kv-storage
// and return if any is still valid
func (w *WhitelistVault) VerifyIP(ip string) (bool, int64, error) {
	// Check it is a valid IP
	address, err := netip.ParseAddr(ip)
	if err != nil {
		return false, 0, err
	}

	now := time.Now()
	veredict := false
	var expirationTimestamp int64

	err = w.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(WHITELIST_BUCKET).Cursor()

		for k, v := c.First(); k != nil; k, v = c.Next() {
			ip_or_cidr := string(k)
			// Check if IP matches key
			if checkEqualsIP(address, ip_or_cidr) || checkIPinCIDR(address, ip_or_cidr) {
				// Check if not expired
				expirationTimestamp, err = byteToTimestamp(v)
				if err != nil {
					return err
				}
				if !isExpired(expirationTimestamp, now) {
					veredict = true
					return nil
				}
			}
		}

		return nil
	})
	if err != nil {
		return false, 0, err
	}
	return veredict, expirationTimestamp, nil
}

// Loop over all the entries in the kv-storage
// and return if any is still valid
func (w *WhitelistVault) CleanInvalidOrExpired() (int, error) {
	now := time.Now()
	count := 0
	err := w.db.Update(func(tx *bolt.Tx) error {
		c := tx.Bucket(WHITELIST_BUCKET).Cursor()

		for k, v := c.First(); k != nil; k, v = c.Next() {
			// Check if invalid value or expired
			expirationTimestamp, err := byteToTimestamp(v)
			if err != nil {
				c.Delete()
				count += 1
				continue
			}
			if isExpired(expirationTimestamp, now) {
				c.Delete()
				count += 1
			}
		}

		return nil
	})
	return count, err
}

// Loop over all the entries in the kv-storage
// and return if any is still valid
func (w *WhitelistVault) GetAll() (map[string]int64, error) {
	whitelisted := make(map[string]int64)
	err := w.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(WHITELIST_BUCKET).Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			// Check if invalid value or expired
			expirationTimestamp, _ := byteToTimestamp(v)
			whitelisted[string(k)] = expirationTimestamp
		}
		return nil
	})
	return whitelisted, err
}

func checkEqualsIP(a netip.Addr, b string) bool {
	addressB, err := netip.ParseAddr(b)
	if err != nil {
		return false
	}
	return a.Compare(addressB) == 0
}

func checkIPinCIDR(address netip.Addr, cidr string) bool {
	network, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}

	return network.Contains(address)
}

func timestampToByte(timestamp int64) []byte {
	buf := make([]byte, binary.MaxVarintLen64)
	n := binary.PutVarint(buf, timestamp)
	return buf[:n]
}

func byteToTimestamp(raw []byte) (int64, error) {
	x, n := binary.Varint(raw)
	if n <= 0 {
		return 0, fmt.Errorf("failure decading raw timestamp, n = [%v]", n)
	}
	return x, nil
}

func isExpired(timestamp int64, now time.Time) bool {
	t := time.Unix(timestamp, 0)
	return now.After(t)
}
