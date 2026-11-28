// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

package hwrand

import "os"

// openDevice opens path for reading, as it is.
func openDevice(path string) (collector, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return &device{f: f}, nil
}
