#!/usr/bin/env python3
"""Extract escrow/payment-channel inventory from pinned postfiatd.
SPDX-License-Identifier: MIT
"""
import argparse, json, re, sys
from pathlib import Path
PIN="0085a1ff885d6a446369cf73a4430f75af22be55"
INPUT_FILES=[
 "include/xrpl/protocol/detail/transactions.macro",
 "include/xrpl/protocol/detail/ledger_entries.macro",
 "include/xrpl/protocol/detail/features.macro",
 "include/xrpl/protocol/TxFlags.h",
 "include/xrpl/protocol/PayChan.h",
 "include/xrpl/protocol/HashPrefix.h",
 "include/xrpl/protocol/TER.h",
 "src/libxrpl/ledger/View.cpp",
 "src/xrpld/app/tx/detail/Escrow.cpp",
 "src/xrpld/app/tx/detail/PayChan.cpp",
 "src/xrpld/conditions/Condition.h",
 "src/xrpld/conditions/Fulfillment.h",
 "src/xrpld/conditions/detail/Condition.cpp",
 "src/xrpld/conditions/detail/Fulfillment.cpp",
 "src/xrpld/conditions/detail/PreimageSha256.h",
 "src/xrpld/rpc/detail/Handler.cpp",
]
E="src/xrpld/app/tx/detail/Escrow.cpp"; P="src/xrpld/app/tx/detail/PayChan.cpp"
C="src/xrpld/conditions/detail/Condition.cpp"; F="src/xrpld/conditions/detail/Fulfillment.cpp"
ANCHORS=[
 ("escrow create tx","include/xrpl/protocol/detail/transactions.macro",r"TRANSACTION\(ttESCROW_CREATE, 1,"),
 ("escrow finish tx","include/xrpl/protocol/detail/transactions.macro",r"TRANSACTION\(ttESCROW_FINISH, 2,"),
 ("escrow cancel tx","include/xrpl/protocol/detail/transactions.macro",r"TRANSACTION\(ttESCROW_CANCEL, 4,"),
 ("paychan create tx","include/xrpl/protocol/detail/transactions.macro",r"TRANSACTION\(ttPAYCHAN_CREATE, 13,"),
 ("paychan fund tx","include/xrpl/protocol/detail/transactions.macro",r"TRANSACTION\(ttPAYCHAN_FUND, 14,"),
 ("paychan claim tx","include/xrpl/protocol/detail/transactions.macro",r"TRANSACTION\(ttPAYCHAN_CLAIM, 15,"),
 ("ltESCROW","include/xrpl/protocol/detail/ledger_entries.macro",r"LEDGER_ENTRY\(ltESCROW, 0x0075,"),
 ("ltPAYCHAN","include/xrpl/protocol/detail/ledger_entries.macro",r"LEDGER_ENTRY\(ltPAYCHAN, 0x0078,"),
 ("tfRenew","include/xrpl/protocol/TxFlags.h",r"tfRenew\s+= 0x00010000"),
 ("tfClose","include/xrpl/protocol/TxFlags.h",r"tfClose\s+= 0x00020000"),
 ("claim mask","include/xrpl/protocol/TxFlags.h",r"tfPayChanClaimMask ="),
 ("CLM prefix","include/xrpl/protocol/HashPrefix.h",r"paymentChannelClaim = detail::make_hash_prefix\('C', 'L', 'M'\)"),
 ("serialize auth","include/xrpl/protocol/PayChan.h",r"serializePayChanAuthorization\("),
 ("after strict","src/libxrpl/ledger/View.cpp",r"return now\.time_since_epoch\(\)\.count\(\) > mark;"),
 ("create timeout required",E,r"We must specify at least one timeout value"),
 ("cancel strictly after finish",E,r"ctx\.tx\[sfCancelAfter\] <= ctx\.tx\[sfFinishAfter\]"),
 ("fix1571 condition or finish",E,r"!ctx\.tx\[~sfFinishAfter\] && !ctx\.tx\[~sfCondition\]"),
 ("suite gate",E,r"condition->type != Type::preimageSha256"),
 ("create reserve owner+1",E,r"accountReserve\(\(\*sle\)\[sfOwnerCount\] \+ 1\)"),
 ("finish fee formula",E,r"extraFee \+= view\.fees\(\)\.base \* \(32 \+ \(fb->size\(\) / 16\)\)"),
 ("finish too soon",E,r"!after\(now, \(\*slep\)\[sfFinishAfter\]\)"),
 ("finish too late",E,r"\(\*slep\)\[~sfCancelAfter\] && after\(now"),
 ("condition mismatch ledger",E,r"if \(cond && \(cond != cb\)\)"),
 ("cancel no time",E,r"No cancel time specified: can't execute at all"),
 ("locked rate divideRound issue",E,r"divideRound\(amount, lockedRate, amount\.issue\(\), true\)"),
 ("locked rate divideRound asset",E,r"divideRound\(amount, lockedRate, amount\.asset\(\), true\)"),
 ("create time comment strictly",E,r"require that they both be strictly greater"),
 ("paychan dst is src",P,r"return temDST_IS_SRC;"),
 ("paychan create cancelAfter",P,r"enabled\(fixPayChanCancelAfter\)"),
 ("fund expiration field",P,r"auto const expiration = \(\*slep\)\[~sfExpiration\];"),
 ("claim curExpiration field",P,r"auto const curExpiration = \(\*slep\)\[~sfExpiration\];"),
 ("fund extend min",P,r"if \(expiration && \*expiration < minExpiration\)"),
 ("claim close renew malformed",P,r"\(flags & tfClose\) && \(flags & tfRenew\)"),
 ("claim sig verify canonical",P,r"verify\(pk, msg\.slice\(\), \*sig, /\*canonical\*/ true\)"),
 ("claim dst needs sig",P,r"txAccount == dst && !ctx_\.tx\[~sfSignature\]"),
 ("claim bad signer",P,r"return temBAD_SIGNER;"),
 ("claim monotonic",P,r"if \(reqBalance <= chanBalance\)"),
 ("renew clears expiration",P,r"\(\*slep\)\[~sfExpiration\] = std::nullopt;"),
 ("close dry or dst",P,r"dst == txAccount \|\| \(\*slep\)\[sfBalance\] == \(\*slep\)\[sfAmount\]\)"),
 ("close refund",P,r"\(\*slep\)\[sfAmount\] - \(\*slep\)\[sfBalance\]"),
 ("condition max128","src/xrpld/conditions/Condition.h",r"maxSerializedCondition = 128"),
 ("fulfillment max256","src/xrpld/conditions/Fulfillment.h",r"maxSerializedFulfillment = 256"),
 ("preimage max128","src/xrpld/conditions/detail/PreimageSha256.h",r"maxPreimageLength = 128"),
 ("fingerprint sha256","src/xrpld/conditions/detail/PreimageSha256.h",r"sha256_hasher h;"),
 ("condition prefix unsupported",C,r"case 1:  // PrefixSha256"),
 ("fulfillment prefix unsupported",F,r"case safe_cast<TagType>\(Type::prefixSha256\):"),
 ("match condition",F,r"return c == f\.condition\(\);"),
 ("TokenEscrow feature","include/xrpl/protocol/detail/features.macro",r"XRPL_FEATURE\(TokenEscrow,"),
 ("CryptoConditionsSuite feature","include/xrpl/protocol/detail/features.macro",r"XRPL_FEATURE\(CryptoConditionsSuite,"),
 ("Escrow retire","include/xrpl/protocol/detail/features.macro",r"XRPL_RETIRE\(Escrow\)"),
 ("account_channels rpc","src/xrpld/rpc/detail/Handler.cpp",r'\{"account_channels"'),
 ("channel_authorize rpc","src/xrpld/rpc/detail/Handler.cpp",r'\{"channel_authorize"'),
 ("channel_verify rpc","src/xrpld/rpc/detail/Handler.cpp",r'\{"channel_verify"'),
]
def fail(m): print(f"extract_inventory: FAIL: {m}",file=sys.stderr); sys.exit(1)
def main():
 ap=argparse.ArgumentParser(); ap.add_argument("--source",required=True); ap.add_argument("--out",required=True)
 a=ap.parse_args(); src,out=Path(a.source),Path(a.out); texts={}
 for rel in INPUT_FILES:
  p=src/rel
  if not p.is_file(): fail(f"missing input {rel}")
  texts[rel]=p.read_text()
 constants={}
 for name,rel in [("maxSerializedCondition","src/xrpld/conditions/Condition.h"),
  ("maxSerializedFulfillment","src/xrpld/conditions/Fulfillment.h"),
  ("maxPreimageLength","src/xrpld/conditions/detail/PreimageSha256.h")]:
  m=re.search(rf"{name} = (\d+)",texts[rel])
  if not m: fail(name)
  constants[name]=int(m.group(1))
 if constants!={"maxSerializedCondition":128,"maxSerializedFulfillment":256,"maxPreimageLength":128}:
  fail(f"constants {constants}")
 txs=[]
 for m in re.finditer(r"TRANSACTION\((tt(?:ESCROW|PAYCHAN)_\w+),\s*(\d+),\s*(\w+),.*?\(\{(.*?)\}\)\)",texts[INPUT_FILES[0]],re.S):
  fields=re.findall(r"\{(sf\w+),\s*(soe\w+)",m.group(4))
  txs.append({"type":m.group(1),"code":int(m.group(2)),"name":m.group(3),
   "fields":[{"field":f,"requirement":r} for f,r in fields]})
 if [t["code"] for t in txs]!=[1,2,4,13,14,15]: fail(f"tx {txs}")
 entries=[]
 for m in re.finditer(r"LEDGER_ENTRY\((lt(?:ESCROW|PAYCHAN)),\s*(0x[0-9A-Fa-f]+),\s*(\w+),",texts[INPUT_FILES[1]]):
  entries.append({"type":m.group(1),"code":m.group(2),"name":m.group(3)})
 if len(entries)!=2: fail(f"entries {entries}")
 feats=[]
 for m in re.finditer(r"XRPL_(FEATURE|FIX)\s*\(\s*(\w*(?:Escrow|PayChan|CryptoCondition)\w*),\s*Supported::(\w+),\s*VoteBehavior::(\w+)\)",texts[INPUT_FILES[2]]):
  feats.append({"kind":m.group(1),"name":m.group(2),"supported":m.group(3),"vote":m.group(4)})
 for m in re.finditer(r"XRPL_RETIRE\((\w*(?:Escrow|PayChan|CryptoCondition)\w*)\)",texts[INPUT_FILES[2]]):
  feats.append({"kind":"RETIRE","name":m.group(1),"supported":"retired","vote":"retired"})
 flags={}
 for name in ["tfRenew","tfClose"]:
  m=re.search(rf"{name}\s+= (0x[0-9A-Fa-f]+)",texts["include/xrpl/protocol/TxFlags.h"])
  flags[name]=int(m.group(1),16)
 codes=sorted(set(re.findall(r"\b(?:tem|tec|tef)[A-Z_]*(?:CRYPTOCONDITION|BAD_EXPIRATION|BAD_SIGNATURE|BAD_SIGNER|UNFUNDED_PAYMENT)[A-Z_]*\b",texts["include/xrpl/protocol/TER.h"])))
 rpc=[r for r in ["account_channels","channel_authorize","channel_verify"] if f'{{"{r}"' in texts["src/xrpld/rpc/detail/Handler.cpp"]]
 if len(rpc)!=3: fail(f"rpc {rpc}")
 anchors=[]
 for label,rel,pat in ANCHORS:
  hits=[i+1 for i,ln in enumerate(texts[rel].splitlines()) if re.search(pat,ln)]
  if len(hits)!=1: fail(f"anchor {label} matches {hits} in {rel}")
  anchors.append({"label":label,"file":rel,"line":hits[0],
   "permalink":f"https://github.com/postfiatorg/postfiatd/blob/{PIN}/{rel}#L{hits[0]}"})
 data={"pinned_commit":PIN,"input_files":INPUT_FILES,"constants":constants,
  "transactions":txs,"ledger_entries":entries,"features":feats,"flags":flags,
  "result_codes":codes,"rpc":rpc,"anchors":anchors}
 (out/"scripts"/"outputs").mkdir(parents=True,exist_ok=True)
 (out/"scripts"/"outputs"/"inventories.json").write_text(json.dumps(data,indent=2,sort_keys=True)+"\n")
 L=[f"# Escrow and Payment-Channel Inventory (pinned {PIN})","",
  "Generated by scripts/extract_inventory.py from pinned git objects; do not edit by hand.","",
  "## Constants",""]+[f"- {k} = {v}" for k,v in sorted(constants.items())]+["",
  "## Transactions",""]+[f"- {t['name']} {t['type']} code {t['code']} fields "+", ".join(x['field']+":"+x['requirement'] for x in t['fields']) for t in txs]+["",
  "## Ledger entries",""]+[f"- {e['name']} {e['type']} code {e['code']}" for e in entries]+["",
  "## Feature/fix/retire rows",""]+[f"- {f['kind']} {f['name']} supported={f['supported']} vote={f['vote']}" for f in feats]+["",
  "## Flags",""]+[f"- {k} = 0x{v:08x}" for k,v in flags.items()]+["",
  "## Result codes (selected)",""]+[f"- {c}" for c in codes]+["",
  "## RPC",""]+[f"- {r}" for r in rpc]+["",
  "## Anchors",""]+[f"- {x['label']}: {x['file']}:{x['line']} {x['permalink']}" for x in anchors]+[""]
 (out/"escrow-inventory.md").write_text("\n".join(L))
 print(f"extract_inventory: pinned commit {PIN}")
 print(f"extract_inventory: input files {len(INPUT_FILES)}")
 print(f"extract_inventory: constants {len(constants)} asserted")
 for k in sorted(constants): print(f"extract_inventory: constant {k}={constants[k]}")
 print(f"extract_inventory: transactions {len(txs)} codes {[t['code'] for t in txs]}")
 print(f"extract_inventory: ledger entries {len(entries)} {[e['type'] for e in entries]}")
 print(f"extract_inventory: feature rows {len(feats)} {feats}")
 print(f"extract_inventory: flags {len(flags)}")
 print(f"extract_inventory: result codes {len(codes)} {codes}")
 print(f"extract_inventory: rpc {rpc}")
 print(f"extract_inventory: anchors {len(anchors)} resolved")
 print("extract_inventory: ALL CHECKS PASSED")
if __name__=="__main__": main()
