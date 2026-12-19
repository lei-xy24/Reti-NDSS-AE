package message

type TypeOfMessage int

const (
	RBC_SEND        TypeOfMessage = 2
	RBC_ECHO        TypeOfMessage = 3
	RBC_READY       TypeOfMessage = 4
	ABA_BVAL        TypeOfMessage = 6
	ABA_AUX         TypeOfMessage = 7
	PRF             TypeOfMessage = 10
	MVBA_DISTRIBUTE TypeOfMessage = 18
	MVBA_FINISH     TypeOfMessage = 19
	WBRBC_PULL_REQ  TypeOfMessage = 20
	WBRBC_PULL_RESP TypeOfMessage = 21

	ABA_CONF   TypeOfMessage = 25
	ABA_FINISH TypeOfMessage = 26

	PRBC_DONE   TypeOfMessage = 30
	PB_VAL      TypeOfMessage = 31
	PB_VOTE     TypeOfMessage = 32
	PB_FINAL    TypeOfMessage = 33
	DATA_HELP_REQ  TypeOfMessage = 34
	DATA_HELP_RESP TypeOfMessage = 35

	CKPS_CBC_VAL     TypeOfMessage = 40
	CKPS_CBC_VOTE    TypeOfMessage = 41
	CKPS_CBC_FINAL   TypeOfMessage = 42
	CKPS_COMMIT_SEND  TypeOfMessage = 43
	CKPS_COMMIT_ECHO  TypeOfMessage = 44
	CKPS_COMMIT_READY TypeOfMessage = 45
	CKPS_VAL_REQ     TypeOfMessage = 46
	CKPS_VAL_RESP    TypeOfMessage = 47

	SMVBA_SPB_VAL  TypeOfMessage = 50
	SMVBA_SPB_VOTE TypeOfMessage = 51
	SMVBA_FIN      TypeOfMessage = 52
	SMVBA_DONE     TypeOfMessage = 53
	SMVBA_HALT     TypeOfMessage = 54
	SMVBA_PREVOTE  TypeOfMessage = 55
	SMVBA_VOTE     TypeOfMessage = 56

	QCBC_PROPOSAL  TypeOfMessage = 60
	QCBC_VOTE      TypeOfMessage = 61
	QCBC_PULL_REQ  TypeOfMessage = 63
	QCBC_PULL_RESP TypeOfMessage = 64

	APDB_STORE  TypeOfMessage = 70
	APDB_STORED TypeOfMessage = 71
	APDB_RECAST TypeOfMessage = 72

	PRF_HIGH         TypeOfMessage = 80
	RA_CT_ECHO       TypeOfMessage = 83
	RA_CT_READY      TypeOfMessage = 84
	APID_OPT_SEND    TypeOfMessage = 88
	APID_OPT_FORWARD TypeOfMessage = 89
	APID_OPT_EXIT    TypeOfMessage = 90
	RETI_REP         TypeOfMessage = 91

	MBA_BV        TypeOfMessage = 100
	MBA_AUX1      TypeOfMessage = 101
	MBA_AUX2      TypeOfMessage = 102
	PCBW_PROPOSE  TypeOfMessage = 103
	SQ_SEND       TypeOfMessage = 104
	SQ_PULL_REQ   TypeOfMessage = 105
	SQ_PULL_RESP  TypeOfMessage = 106

	RA_OPT_ECHO_FULL TypeOfMessage = 110
	RA_OPT_ECHO_FRAG TypeOfMessage = 111
	RA_OPT_READY     TypeOfMessage = 112
	RA_OPT_FRAG_REQ  TypeOfMessage = 113
	RA_OPT_FRAG_RESP TypeOfMessage = 114

	APID_LAZY_SEND      TypeOfMessage = 115
	APID_LAZY_FWD_HDR   TypeOfMessage = 116
	APID_LAZY_FWD_BOT   TypeOfMessage = 117
	APID_LAZY_FWD_SHARD TypeOfMessage = 118
	APID_LAZY_EXIT      TypeOfMessage = 119

	MYSTICETI_BLOCK     TypeOfMessage = 120
	MYSTICETI_SYNC_REQ  TypeOfMessage = 121
	MYSTICETI_SYNC_RESP TypeOfMessage = 122

	RA_FAST_ECHO_FULL TypeOfMessage = 130
	RA_FAST_ECHO_FRAG TypeOfMessage = 131
	RA_FAST_READY     TypeOfMessage = 132
	RA_FAST_FRAG_REQ  TypeOfMessage = 133
	RA_FAST_FRAG_RESP TypeOfMessage = 134

	APID_FAST_SEND      TypeOfMessage = 135
	APID_FAST_FWD_BOT   TypeOfMessage = 136
	APID_FAST_FWD_SHARD TypeOfMessage = 137
	APID_FAST_EXIT      TypeOfMessage = 138

	TPKE_DEC TypeOfMessage = 140

	RETI_MVBA_SEND     TypeOfMessage = 150
	RETI_MVBA_REP      TypeOfMessage = 151
	RETI_MVBA_FWD      TypeOfMessage = 152
	RETI_MVBA_RA_ECHO  TypeOfMessage = 153
	RETI_MVBA_RA_READY TypeOfMessage = 154
	RETI_MVBA_EXIT     TypeOfMessage = 155
)

type ProtocolType int

const (
	RBC   ProtocolType = 1
	ABA   ProtocolType = 2
	ECRBC ProtocolType = 3
	MVBA  ProtocolType = 6
)
