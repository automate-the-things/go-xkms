// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build linux

package fido2

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// Absolute roots of the two kernel-exported trees this enumerator walks:
// /dev holds the hidraw character devices themselves, and the sysfs class
// directory holds the matching metadata (vendor, product, serial) for each.
const (
	devDir         = "/dev"
	hidrawClassDir = "/sys/class/hidraw"
)

// LinuxHIDDevice implements HIDDevice for Linux using raw HID access
type LinuxHIDDevice struct {
	path string

	// mu guards file, which Close takes away while a Read or Write may still
	// run. It is never held across a call on the file: Close would wait for it.
	mu   sync.Mutex
	file *os.File

	vendorID     uint16
	productID    uint16
	manufacturer string
	product      string
	serialNumber string
}

// LinuxHIDDeviceEnumerator implements HIDDeviceEnumerator for Linux
type LinuxHIDDeviceEnumerator struct{}

// NewLinuxHIDDeviceEnumerator creates a new Linux HID device enumerator
func NewLinuxHIDDeviceEnumerator() *LinuxHIDDeviceEnumerator {
	return &LinuxHIDDeviceEnumerator{}
}

// NewDefaultEnumerator returns the default HID device enumerator for the platform
func NewDefaultEnumerator() HIDDeviceEnumerator {
	return NewLinuxHIDDeviceEnumerator()
}

// Enumerate finds all HID devices, optionally filtered by vendor and product ID
func (e *LinuxHIDDeviceEnumerator) Enumerate(vendorID, productID uint16) ([]HIDDevice, error) {
	var devices []HIDDevice

	// Look for hidraw devices
	hidrawPath := hidrawClassDir
	entries, err := os.ReadDir(hidrawPath)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to read hidraw devices", Err: err}
	}

	for _, entry := range entries {
		devicePath := filepath.Join(devDir, entry.Name())

		// Read device info from sysfs
		sysPath := filepath.Join(hidrawPath, entry.Name(), "device")

		vid, pid := readVendorProductID(sysPath)
		if vid == 0 && pid == 0 {
			continue
		}

		// Apply vendor/product filter if specified
		if vendorID != 0 && vid != vendorID {
			continue
		}
		if productID != 0 && pid != productID {
			continue
		}

		// Check if this is a FIDO device by looking at the HID usage page
		if !isFIDODevice(sysPath) {
			continue
		}

		manufacturer := readSysfsString(sysPath, "manufacturer")
		product := readSysfsString(sysPath, "product")
		serial := readSysfsString(sysPath, "serial")

		device := &LinuxHIDDevice{
			path:         devicePath,
			vendorID:     vid,
			productID:    pid,
			manufacturer: manufacturer,
			product:      product,
			serialNumber: serial,
		}

		devices = append(devices, device)
	}

	return devices, nil
}

// Open opens a specific HID device by path
func (e *LinuxHIDDeviceEnumerator) Open(path string) (HIDDevice, error) {
	// Get device info from sysfs
	deviceName := filepath.Base(path)
	sysPath := filepath.Join(hidrawClassDir, deviceName, "device")

	vid, pid := readVendorProductID(sysPath)
	manufacturer := readSysfsString(sysPath, "manufacturer")
	product := readSysfsString(sysPath, "product")
	serial := readSysfsString(sysPath, "serial")

	// Open the device
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("failed to open HID device %s", path), Err: err}
	}

	return &LinuxHIDDevice{
		path:         path,
		file:         file,
		vendorID:     vid,
		productID:    pid,
		manufacturer: manufacturer,
		product:      product,
		serialNumber: serial,
	}, nil
}

// hidrawUnnumberedReportID is the report number a hidraw write carries for a
// device without numbered reports, as every FIDO authenticator is. Linux
// Documentation/hid/hidraw.rst, "write()": the first byte of the buffer is the
// report number, 0 when the device uses none, and the report data follows.
const hidrawUnnumberedReportID byte = 0x00

// Write sends one output report to the HID device. It prepends
// hidrawUnnumberedReportID to data, as hidraw requires, and writes the report
// in a single call. The returned count is the number of the caller's bytes
// written, len(data) on success, and excludes the report ID.
func (d *LinuxHIDDevice) Write(data []byte) (int, error) {
	file, err := d.openFile()
	if err != nil {
		return 0, err
	}
	report := make([]byte, len(data)+1)
	report[0] = hidrawUnnumberedReportID
	copy(report[1:], data)

	n, err := file.Write(report)
	if err != nil {
		return 0, &errs.Wrapped{Msg: "failed to write HID report", Err: err}
	}
	if n != len(report) {
		return 0, &errs.Message{Msg: fmt.Sprintf("short HID report write: %d of %d bytes", n, len(report))}
	}
	return len(data), nil
}

// Read reads data from the HID device
func (d *LinuxHIDDevice) Read(data []byte) (int, error) {
	file, err := d.openFile()
	if err != nil {
		return 0, err
	}
	return file.Read(data)
}

// Close closes the HID device. A Read or Write that runs at the same time
// fails or finishes as os.File decides, and a later one fails. A repeated Close
// does nothing.
func (d *LinuxHIDDevice) Close() error {
	d.mu.Lock()
	file := d.file
	d.file = nil
	d.mu.Unlock()

	if file == nil {
		return nil
	}
	return file.Close()
}

// openFile returns the file of the device, or an error when the device was
// never opened or has been closed.
func (d *LinuxHIDDevice) openFile() (*os.File, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.file == nil {
		return nil, &errs.Message{Msg: "device not open"}
	}
	return d.file, nil
}

// Path returns the device path
func (d *LinuxHIDDevice) Path() string {
	return d.path
}

// ProductID returns the product ID
func (d *LinuxHIDDevice) ProductID() uint16 {
	return d.productID
}

// VendorID returns the vendor ID
func (d *LinuxHIDDevice) VendorID() uint16 {
	return d.vendorID
}

// Product returns the product name
func (d *LinuxHIDDevice) Product() string {
	return d.product
}

// Manufacturer returns the manufacturer name
func (d *LinuxHIDDevice) Manufacturer() string {
	return d.manufacturer
}

// SerialNumber returns the serial number
func (d *LinuxHIDDevice) SerialNumber() string {
	return d.serialNumber
}

// Helper functions

func readSysfsString(basePath, name string) string {
	// Try direct path first
	data, err := os.ReadFile(filepath.Join(basePath, name))
	if err == nil {
		return strings.TrimSpace(string(data))
	}

	// Try uevent file
	ueventPath := filepath.Join(basePath, "uevent")
	data, err = os.ReadFile(ueventPath)
	if err != nil {
		return ""
	}

	prefix := strings.ToUpper(name) + "="
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
	}

	return ""
}

func readVendorProductID(sysPath string) (uint16, uint16) {
	// Try to read from uevent
	ueventPath := filepath.Join(sysPath, "uevent")
	data, err := os.ReadFile(ueventPath)
	if err != nil {
		// Try parent HID device path
		hidPath := filepath.Join(sysPath, "..", "uevent")
		data, err = os.ReadFile(hidPath)
		if err != nil {
			return 0, 0
		}
	}

	var vid, pid uint32
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "HID_ID=") {
			// Format: HID_ID=0003:00001050:00000407
			// where the second field is vendor ID (8 hex chars) and third is product ID (8 hex chars)
			parts := strings.Split(strings.TrimPrefix(line, "HID_ID="), ":")
			if len(parts) >= 3 {
				n, err := fmt.Sscanf(parts[1], "%08X", &vid)
				if err != nil || n != 1 {
					log.Printf("failed to parse vendor ID from '%s': %v", parts[1], err)
				}
				n, err = fmt.Sscanf(parts[2], "%08X", &pid)
				if err != nil || n != 1 {
					log.Printf("failed to parse product ID from '%s': %v", parts[2], err)
				}
			}
		}
	}

	return uint16(vid), uint16(pid)
}

func isFIDODevice(sysPath string) bool {
	// Check the HID report descriptor for FIDO usage page (0xF1D0)
	// The usage page is typically in the first few bytes of the descriptor

	// First try to read the report descriptor
	rdescPath := filepath.Join(sysPath, "report_descriptor")
	rdesc, err := os.ReadFile(rdescPath)
	if err != nil {
		// If we can't read the descriptor, try the parent path
		rdescPath = filepath.Join(sysPath, "..", "report_descriptor")
		rdesc, err = os.ReadFile(rdescPath)
		if err != nil {
			// Fall back to checking modalias for FIDO devices
			return checkModaliasFIDO(sysPath)
		}
	}

	// Parse HID report descriptor looking for usage page 0xF1D0
	// Usage page format: 0x06 (usage page tag) followed by 2 bytes
	for i := 0; i < len(rdesc)-2; i++ {
		if rdesc[i] == 0x06 { // Usage page tag (2 bytes)
			usagePage := uint16(rdesc[i+1]) | uint16(rdesc[i+2])<<8
			if usagePage == HIDUsagePage {
				return true
			}
		}
	}

	return false
}

func checkModaliasFIDO(sysPath string) bool {
	// Check modalias for USB interface class (0x03 for HID)
	// and FIDO-compatible devices typically have specific patterns
	modaliasPath := filepath.Join(sysPath, "modalias")
	data, err := os.ReadFile(modaliasPath)
	if err != nil {
		return false
	}

	modalias := string(data)

	// Known FIDO device vendor IDs
	fidoVendors := []string{
		"1050:", // Yubico
		"096E:", // Feitian
		"20A0:", // Nitrokey
		"F1D0:", // FIDO Alliance VID
		"2581:", // Plug-up
		"24DC:", // Token2
	}

	for _, vendor := range fidoVendors {
		if strings.Contains(strings.ToUpper(modalias), vendor) {
			return true
		}
	}

	return false
}

// fcntl and rawInfoIoctl are the control syscalls on an open device. They are
// variables so that a test can act while one runs.
var (
	fcntl = func(fd, cmd, arg uintptr) (uintptr, error) {
		result, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, cmd, arg)
		if errno != 0 {
			return 0, errno
		}
		return result, nil
	}
	rawInfoIoctl = func(fd uintptr, info *hidrawDevInfo) error {
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, HIDIOCGRAWINFO, uintptr(unsafe.Pointer(info)))
		if errno != 0 {
			return errno
		}
		return nil
	}
)

// control calls f with the open device and its descriptor. A Close at the same
// time releases the descriptor only after f has returned, so its number cannot
// come to name another file while f uses it.
func (d *LinuxHIDDevice) control(f func(file *os.File, fd uintptr) error) error {
	file, err := d.openFile()
	if err != nil {
		return err
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return &errs.Wrapped{Msg: "failed to access the HID device", Err: err}
	}
	var failed error
	if err := conn.Control(func(fd uintptr) { failed = f(file, fd) }); err != nil {
		return &errs.Wrapped{Msg: "failed to access the HID device", Err: err}
	}
	return failed
}

// SetNonBlocking sets the device to non-blocking mode, or back to blocking
// mode. After either, Close does not wait for a Read that still runs: the
// descriptor is released once that Read has returned.
func (d *LinuxHIDDevice) SetNonBlocking(nonBlocking bool) error {
	return d.control(func(file *os.File, fd uintptr) error {
		// Fd is called for its effect, which SyscallConn does not have: it tells
		// file that a call on it may block, or Close would wait for that call.
		file.Fd()

		flags, err := fcntl(fd, syscall.F_GETFL, 0)
		if err != nil {
			return &errs.Wrapped{Msg: "failed to get file flags", Err: err}
		}
		if nonBlocking {
			flags |= syscall.O_NONBLOCK
		} else {
			flags &^= syscall.O_NONBLOCK
		}
		if _, err := fcntl(fd, syscall.F_SETFL, flags); err != nil {
			return &errs.Wrapped{Msg: "failed to set file flags", Err: err}
		}
		return nil
	})
}

// IOCTL constants for HID
const (
	HIDIOCGRAWINFO    = 0x80084803
	HIDIOCGRAWNAME128 = 0x81804804
	HIDIOCGRAWPHYS128 = 0x81804805
	HIDIOCGFEATURE    = 0xC0014807
	HIDIOCSFEATURE    = 0xC0014806
	HIDIOCGRDESCSIZE  = 0x80044801
	HIDIOCGRDESC      = 0x90044802
)

type hidrawDevInfo struct {
	bustype uint32
	vendor  int16
	product int16
}

// GetRawInfo gets the raw HID device info using ioctl. It leaves the device in
// the mode it is in.
func (d *LinuxHIDDevice) GetRawInfo() (bustype uint32, vendor, product int16, err error) {
	var info hidrawDevInfo
	err = d.control(func(_ *os.File, fd uintptr) error {
		if err := rawInfoIoctl(fd, &info); err != nil {
			return &errs.Wrapped{Msg: "ioctl HIDIOCGRAWINFO failed", Err: err}
		}
		return nil
	})
	if err != nil {
		return 0, 0, 0, err
	}
	return info.bustype, info.vendor, info.product, nil
}
