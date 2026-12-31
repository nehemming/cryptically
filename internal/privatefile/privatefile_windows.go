package privatefile

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

const advice = "in its Properties, Security, only you, SYSTEM and Administrators may have write access"

// write is every right that lets its holder change a file, or replace one in a directory.
const write = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | fileDeleteChild | windows.DELETE |
	windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL

const fileDeleteChild = 0x40

// trustedInstaller is the account that owns the files of Windows itself.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// checkWay looks at the directory of a path and at that of the file it leads to, or at the path itself
// if that is a directory. Making a link needs special rights on Windows, and everyone can make new
// directories at the top of a drive, so it does not look further.
func checkWay(path string) error {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("check permissions: %w", err)
	}

	directories := []string{filepath.Dir(path), filepath.Dir(target)}
	if info, err := os.Stat(target); err == nil && info.IsDir() {
		directories = []string{target}
	}

	for _, path := range directories {
		if err := checkOne(path); err != nil {
			return err
		}
	}

	return nil
}

func checkOne(path string) error {
	directory, err := os.Open(path) //nolint:gosec // the caller chooses the path
	if err != nil {
		return fmt.Errorf("check permissions: %w", err)
	}

	defer func() { _ = directory.Close() }()

	shared, err := changeable(directory)
	if err != nil {
		return fmt.Errorf("check permissions: %w", err)
	}

	if shared {
		return errDirectory(path)
	}

	return nil
}

// changeable reports whether users other than this one and administrators can change an open
// file or directory.
func changeable(file *os.File) (bool, error) {
	descriptor, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, fmt.Errorf("read security settings: %w", err)
	}

	trusted, err := trustedAccounts()
	if err != nil {
		return false, err
	}

	owner, _, err := descriptor.Owner()
	if err != nil {
		return false, fmt.Errorf("read owner: %w", err)
	}

	list, _, err := descriptor.DACL()
	if err != nil {
		return false, fmt.Errorf("read access list: %w", err)
	}

	// A file without a list is open to everyone.
	if !slices.Contains(trusted, owner.String()) || list == nil {
		return true, nil
	}

	for i := range uint32(list.AceCount) {
		var entry *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(list, i, &entry); err != nil {
			return false, fmt.Errorf("read access list: %w", err)
		}

		if entry.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || entry.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}

		// Other kinds of entry are laid out differently, and are not used on ordinary files.
		if entry.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return true, nil
		}

		account := (*windows.SID)(unsafe.Pointer(&entry.SidStart)) //nolint:gosec // the account is stored inside the entry
		if entry.Mask&write != 0 && !slices.Contains(trusted, account.String()) {
			return true, nil
		}
	}

	return false, nil
}

// trustedAccounts returns this user and the accounts that can change any file anyway.
func trustedAccounts() ([]string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("find current user: %w", err)
	}

	accounts := []string{user.User.Sid.String(), trustedInstaller}

	for _, known := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid, windows.WinCreatorOwnerRightsSid,
	} {
		account, err := windows.CreateWellKnownSid(known)
		if err != nil {
			return nil, fmt.Errorf("find system accounts: %w", err)
		}

		accounts = append(accounts, account.String())
	}

	return accounts, nil
}
