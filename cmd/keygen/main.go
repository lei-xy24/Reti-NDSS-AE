package main

import (
	"flag"
	"log"
	"bftlib/src/config"
	"bftlib/src/cryptolib"
	"bftlib/src/cryptolib/bls"
	"bftlib/src/cryptolib/ecdsa"
	prf "bftlib/src/cryptolib/threshprf"
	"bftlib/src/utils"
)

const helpText = `
Generate threshold PRF keys, pairwise HMAC channel keys, and BLS12-381 keys.
Usage:
  keygen [flags] <n> <f>
  n: total number of replicas
  f: maximum number of Byzantine faulty replicas (PRF threshold k = f + 1; BLS election threshold = n - f)
`

func main() {
	helpPtr := flag.Bool("help", false, helpText)
	homePtr := flag.String("home", "", "project root directory (defaults to current repo root)")
	flag.Parse()

	args := flag.Args()
	if *helpPtr || len(args) < 2 {
		log.Print(helpText)
		return
	}

	n, err1 := utils.StringToInt64(args[0])
	f, err2 := utils.StringToInt64(args[1])
	if err1 != nil || err2 != nil || n <= 0 || f < 0 || f+1 > n {
		log.Fatalf("[Keygen] invalid arguments n=%q, f=%q", args[0], args[1])
	}
	k := f + 1

	homeDir, err := config.ResolveHomeDir(*homePtr)
	if err != nil {
		log.Fatalf("[Keygen] failed to resolve home directory: %v", err)
	}

	coinThresh := int(n - f)
	log.Printf("[Keygen] generating threshold PRF (k=%d & high=%d), pairwise MAC, BLS12-381 (coinThresh=%d), and Bulletin-PKI ECDSA keys for n=%d, f=%d under %s",
		k, coinThresh, coinThresh, n, f, homeDir)
	if err := prf.SaveDealerKeys(homeDir, n, k); err != nil {
		log.Fatalf("[Keygen] threshold PRF key generation failed: %v", err)
	}
	if err := prf.SaveDealerKeysDir(homeDir, prf.HighSubDir, n, int64(coinThresh)); err != nil {
		log.Fatalf("[Keygen] high-threshold PRF key generation failed: %v", err)
	}
	if err := cryptolib.SaveMACKeyDealer(homeDir, n); err != nil {
		log.Fatalf("[Keygen] pairwise MAC key generation failed: %v", err)
	}
	if err := bls.SaveDealerKeys(homeDir, int(n), coinThresh); err != nil {
		log.Fatalf("[Keygen] BLS12-381 key generation failed: %v", err)
	}
	if err := ecdsa.SaveDealerKeys(homeDir, int(n)); err != nil {
		log.Fatalf("[Keygen] ECDSA key generation failed: %v", err)
	}
}
