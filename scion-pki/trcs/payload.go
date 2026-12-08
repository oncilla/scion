// Copyright 2020 Anapaya Systems
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package trcs

import (
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"fmt"
	"os"
	"sort"

	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v4"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/private/app/command"
	"github.com/scionproto/scion/scion-pki/conf"
)

func newPayload(pather command.Pather) *cobra.Command {
	var flags struct {
		out       string
		tmpl      string
		pred      string
		trcN      string
		format    string
		dropRoots bool
	}

	cmd := &cobra.Command{
		Use:   "payload",
		Short: "Generate new TRC payload",
		Example: fmt.Sprintf(`  %[1]s payload -t template.toml -o payload.der
  %[1]s payload -t template.toml -o payload.der -p predecessor.trc
		`,
			pather.CommandPath()),
		Long: `'payload' creates the asn.1 encoded der file.

To update an existing TRC the predecessor TRC needs to be specified.

To inspect the created asn.1 file you can use the openssl tool::

 openssl asn1parse -inform DER -i -in payload.der

(for more information see 'man asn1parse')
`,
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			cfg, err := conf.LoadTRC(flags.tmpl)
			if err != nil {
				return serrors.Wrap("failed to load template file", err)
			}

			pred, err := loadPredecessor(cfg.SerialVersion == cfg.BaseVersion, flags.pred)
			if err != nil {
				return err
			}
			prepareCfg(&cfg, pred)
			trc, err := CreatePayload(cfg, pred)
			if err != nil {
				return serrors.Wrap("failed to marshal TRC", err)
			}
			if pred != nil {
				update, err := trc.ValidateUpdate(pred)
				if err != nil {
					return serrors.Wrap("validating update", err)
				}
				printUpdate(update)
				if err := checkFreeze(trc, pred, flags.trcN, flags.dropRoots); err != nil {
					return err
				}
			}
			raw, err := trc.Encode()
			if err != nil {
				return serrors.Wrap("encoding payload", err)
			}
			if flags.format == "pem" {
				raw = pem.EncodeToMemory(&pem.Block{
					Type:  "TRC PAYLOAD",
					Bytes: raw,
				})
			}
			err = os.WriteFile(flags.out, raw, 0644)
			if err != nil {
				return serrors.Wrap("failed to write file", err, "file", flags.out)
			}
			fmt.Printf("Successfully created payload at %s\n", flags.out)
			return nil
		},
	}

	addOutputFlag(&flags.out, cmd)
	cmd.Flags().StringVarP(&flags.tmpl, "template", "t", "", "Template file (required)")
	cmd.MarkFlagRequired("template")
	cmd.Flags().StringVarP(&flags.pred, "predecessor", "p", "", "Predecessor TRC")
	cmd.Flags().StringVar(&flags.format, "format", "der", "Output format (der|pem)")
	cmd.Flags().StringVar(&flags.trcN, "trc-n", "",
		"TRC N, the newest TRC whose certificates all use ECDSA, for the freeze check.\n"+
			"Defaults to the predecessor if its certificates all use ECDSA.")
	cmd.Flags().BoolVar(&flags.dropRoots, "allow-dropping-trc-n-roots", false,
		"Create the payload even if it drops root certificates of TRC N while TRC N\n"+
			"is valid. Draft-15 relying parties can then no longer verify signatures.")

	joined := command.Join(pather, cmd)
	cmd.AddCommand(
		newPayloadDummy(joined),
	)

	return cmd
}

//go:embed testdata/admin/ISD1-B1-S1.pld.der
var dummyPayload []byte

func newPayloadDummy(_ command.Pather) *cobra.Command {
	var flags struct {
		format string
	}

	cmd := &cobra.Command{
		Use:   "dummy",
		Short: "Generate dummy TRC payload",
		Long: `'dummy' creates a dummy TRC payload.

The output of this command can be used to test that you have access to the necessary
cryptographic material. This is especially useful when preparing for a TRC signing
ceremony.
`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if flags.format == "pem" {
				raw := pem.EncodeToMemory(&pem.Block{
					Type:  "TRC PAYLOAD",
					Bytes: dummyPayload,
				})
				_, err := fmt.Fprint(cmd.OutOrStdout(), string(raw))
				return err
			}
			if isatty.IsTerminal(os.Stdout.Fd()) {
				return fmt.Errorf("refusing to write DER encoded bytes to tty")
			}
			_, err := fmt.Fprint(cmd.OutOrStdout(), string(dummyPayload))
			return err
		},
	}
	cmd.Flags().StringVar(&flags.format, "format", "pem", "Output format (der|pem)")
	return cmd
}

// checkFreeze checks that the TRC keeps the root certificates of TRC N while
// TRC N is valid (see CheckTRCNRoots). TRC N is read from trcNFile, or is the
// predecessor if its certificates all use ECDSA. If TRC N is not known, the
// check is skipped with a warning.
func checkFreeze(trc, pred *cppki.TRC, trcNFile string, allowDrop bool) error {
	trcN := pred
	if trcNFile != "" {
		signed, err := DecodeFromFile(trcNFile)
		if err != nil {
			return serrors.Wrap("loading TRC N", err, "file", trcNFile)
		}
		if !signed.TRC.OnlyECDSA() {
			return serrors.New("TRC N contains certificates that do not use ECDSA",
				"file", trcNFile)
		}
		trcN = &signed.TRC
	} else if !pred.OnlyECDSA() && !trc.OnlyECDSA() {
		fmt.Fprintln(os.Stderr, "WARNING: TRC N is unknown, the root certificates of TRC N"+
			" are not checked. Specify TRC N via --trc-n.")
		return nil
	}
	err := CheckTRCNRoots(trc, trcN)
	switch {
	case err == nil:
		return nil
	case allowDrop:
		fmt.Fprintf(os.Stderr, "WARNING: %s\n", err)
		return nil
	default:
		return serrors.Wrap("freeze check failed (override with "+
			"--allow-dropping-trc-n-roots)", err)
	}
}

func loadPredecessor(base bool, pred string) (*cppki.TRC, error) {
	if base && pred != "" {
		return nil, serrors.New("predecessor specified for base TRC")
	}
	if base {
		fmt.Println("Generating payload for base TRC.")
		return nil, nil
	}
	if pred == "" {
		return nil, serrors.New("missing predecessor file." +
			" Specify the predecessor TRC via --predecessor")
	}
	trc, err := DecodeFromFile(pred)
	if err != nil {
		return nil, serrors.Wrap("loading predecessor TRC", err, "file", pred)
	}
	fmt.Println("Generating payload for TRC update.")
	return &trc.TRC, nil
}

func prepareCfg(cfg *conf.TRC, pred *cppki.TRC) {
	if pred == nil {
		sort.Slice(cfg.AuthoritativeASes, func(i, j int) bool {
			return cfg.AuthoritativeASes[i] < cfg.AuthoritativeASes[j]
		})
		sort.Slice(cfg.CoreASes, func(i, j int) bool {
			return cfg.CoreASes[i] < cfg.CoreASes[j]
		})
		return
	}
	// Keep this! TRCs generated with old version of the tool might not be
	// sorted.
	cfg.AuthoritativeASes = mimicOrder(cfg.AuthoritativeASes, pred.AuthoritativeASes)
	cfg.CoreASes = mimicOrder(cfg.CoreASes, pred.CoreASes)
	sort.Ints(cfg.Votes)
}

// mimicOrder mimics the order of the predecessor sequence. In a regular update,
// the sequence MUST not be changed, thus we attempt to mimic the order of the
// predecessor.
func mimicOrder(next, predecessor []addr.AS) []addr.AS {
	if len(next) != len(predecessor) {
		return next
	}
	m := map[addr.AS]struct{}{}
	for _, as := range predecessor {
		m[as] = struct{}{}
	}
	for _, as := range next {
		if _, ok := m[as]; !ok {
			return next
		}
	}
	return predecessor
}

func printUpdate(update cppki.Update) {
	type desc struct {
		Type   string `yaml:"type"`
		CN     string `yaml:"common name"`
		Serial string `yaml:"serial number"`
	}
	var descs []desc
	for _, v := range []struct {
		Type  string
		Certs []*x509.Certificate
	}{
		{Type: "vote", Certs: update.Votes},
		{Type: "proof of possession", Certs: update.NewVoters},
		{Type: "acknowledgement", Certs: update.RootAcknowledgments},
	} {
		sort.Slice(v.Certs, func(i, j int) bool {
			return v.Certs[i].Subject.CommonName < v.Certs[j].Subject.CommonName
		})
		for _, cert := range v.Certs {
			descs = append(descs, desc{
				Type:   v.Type,
				CN:     cert.Subject.CommonName,
				Serial: fmt.Sprintf("% X", cert.SerialNumber.Bytes()),
			})
		}

	}
	out, err := yaml.Marshal(map[string][]desc{"required signatures": descs})
	if err != nil {
		return
	}
	fmt.Printf("\n%s\n", string(out))
}
