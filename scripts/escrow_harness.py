#!/usr/bin/env python3
"""Deterministic model of pinned escrow/payment-channel rules.
Expected values are explicit tables traced to source in report/index.
SPDX-License-Identifier: MIT
"""
import hashlib
from fractions import Fraction
cases=[]
def add(cat,inputs,result,expected):
 cases.append((cat,inputs,result,expected))

# EscrowCreate preflight: amount>0; at least one timeout; cancel>finish strict;
# fix1571: finish or condition required. (Escrow.cpp preflight)
for amt,fin,can,cond,fix,exp in [
 (100,10,20,0,1,"tesSUCCESS"),(0,10,20,0,1,"temBAD_AMOUNT"),
 (-5,10,20,0,1,"temBAD_AMOUNT"),(100,None,None,0,1,"temBAD_EXPIRATION"),
 (100,10,10,0,1,"temBAD_EXPIRATION"),(100,20,10,0,1,"temBAD_EXPIRATION"),
 (100,10,11,0,1,"tesSUCCESS"),(100,None,20,0,1,"temMALFORMED"),
 (100,None,20,1,1,"tesSUCCESS"),(100,None,20,0,0,"tesSUCCESS"),
 (100,10,None,0,1,"tesSUCCESS"),(1,0,1,0,1,"tesSUCCESS"),
 (100,None,None,1,1,"temBAD_EXPIRATION"),(100,5,5,1,0,"temBAD_EXPIRATION"),
]:
 def create(amt,fin,can,cond,fix):
  if amt<=0: return "temBAD_AMOUNT"
  if fin is None and can is None: return "temBAD_EXPIRATION"
  if fin is not None and can is not None and can<=fin: return "temBAD_EXPIRATION"
  if fix and fin is None and not cond: return "temMALFORMED"
  return "tesSUCCESS"
 add("escrow_create_preflight",f"amt={amt} finish={fin} cancel={can} cond={cond} fix1571={fix}",create(amt,fin,can,cond,fix),exp)

# Condition types: deserialize supports only tag0 preimage; 1-4 unsupported,
# other unknown. Create gate after deserialize.
for tag,exp in [(0,"preimageSha256"),(1,"unsupported_type"),(2,"unsupported_type"),
 (3,"unsupported_type"),(4,"unsupported_type"),(5,"unknown_type"),(31,"long_tag")]:
 add("condition_type",f"tag={tag}","preimageSha256" if tag==0 else ("unsupported_type" if tag<5 else ("long_tag" if tag==31 else "unknown_type")),exp)

# Preimage: fingerprint=sha256(payload), cost=len, max128; match type+cost+fp.
for payload,expfp in [(b"","e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
 (b"a","ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"),
 (b"hello","2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"),
 (b"abc","ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")]:
 fp=hashlib.sha256(payload).hexdigest()
 add("preimage_fingerprint",f"payload={payload!r}",f"cost={len(payload)} fp={fp}",f"cost={len(payload)} fp={expfp}")
for ln,exp in [(0,"ok"),(1,"ok"),(127,"ok"),(128,"ok"),(129,"preimage_too_long"),(256,"preimage_too_long")]:
 add("preimage_length",f"len={ln}","ok" if ln<=128 else "preimage_too_long",exp)
for cost,ln,exp in [(5,5,"match"),(4,5,"no_match"),(6,5,"no_match"),(0,0,"match"),(128,128,"match"),(129,129,"preimage_too_long")]:
 r="preimage_too_long" if cost>128 else ("match" if cost==ln else "no_match")
 add("condition_cost_match",f"condCost={cost} preimageLen={ln}",r,exp)
for typ,fpok,costok,exp in [(0,1,1,"match"),(0,0,1,"no_match"),(0,1,0,"no_match"),(1,1,1,"no_match")]:
 add("condition_match_fields",f"type={typ} fpMatch={fpok} costMatch={costok}",
     "match" if typ==0 and fpok and costok else "no_match",exp)
# Size predicates only (not successful deserialization): condition checks
# remaining slice after outer preamble vs 128; fulfillment declared length vs 256.
for sz,exp in [(0,"size_ok"),(1,"size_ok"),(128,"size_ok"),(129,"large_size")]:
 add("condition_size_predicate",f"remaining={sz}","size_ok" if sz<=128 else "large_size",exp)
for sz,exp in [(0,"size_ok"),(1,"size_ok"),(256,"size_ok"),(257,"large_size")]:
 add("fulfillment_size_predicate",f"declaredLen={sz}","size_ok" if sz<=256 else "large_size",exp)
for sz,exp in [(0,"buffer_empty"),(1,"short_preamble"),(2,"preamble_ok")]:
 add("condition_original_buffer",f"serializedLen={sz}","buffer_empty" if sz==0 else ("short_preamble" if sz<2 else "preamble_ok"),exp)

# Finish extra fee: base*(32+size//16)
for size,exp in [(0,32),(1,32),(15,32),(16,33),(31,33),(32,34),(47,34),(48,35),
 (128,40),(255,47),(256,48),(160,42)]:
 add("finish_extra_fee_units",f"fulfillmentSize={size}",32+size//16,exp)

# Finish/cancel time fix1571: after(now,mark)=now>mark.
# finish: reject if finish and now<=finish; reject if cancel and now>cancel.
# cancel: reject if no cancel or now<=cancel.
for now,fin,can,exp in [
 (9,10,20,"tecNO_PERMISSION"),(10,10,20,"tecNO_PERMISSION"),(11,10,20,"tesSUCCESS"),
 (20,10,20,"tesSUCCESS"),(21,10,20,"tecNO_PERMISSION"),(10,None,20,"tesSUCCESS"),
 (20,None,20,"tesSUCCESS"),(21,None,20,"tecNO_PERMISSION"),(100,10,None,"tesSUCCESS"),
 (10,10,None,"tecNO_PERMISSION"),(0,0,1,"tecNO_PERMISSION"),(1,0,1,"tesSUCCESS"),
]:
 r="tecNO_PERMISSION" if (fin is not None and now<=fin) or (can is not None and now>can) else "tesSUCCESS"
 add("escrow_finish_time",f"now={now} finish={fin} cancel={can}",r,exp)
for now,can,exp in [(9,10,"tecNO_PERMISSION"),(10,10,"tecNO_PERMISSION"),(11,10,"tesSUCCESS"),
 (100,None,"tecNO_PERMISSION"),(0,0,"tecNO_PERMISSION"),(1,0,"tesSUCCESS"),(20,20,"tecNO_PERMISSION"),(21,20,"tesSUCCESS")]:
 r="tesSUCCESS" if can is not None and now>can else "tecNO_PERMISSION"
 add("escrow_cancel_time",f"now={now} cancel={can}",r,exp)
# Create time: fix1571 rejects after(close,mark) i.e. close>mark; equal allowed.
# Pre-fix rejects close>=mark.
for close,mark,fix,exp in [(9,10,1,"tesSUCCESS"),(10,10,1,"tesSUCCESS"),(11,10,1,"tecNO_PERMISSION"),
 (9,10,0,"tesSUCCESS"),(10,10,0,"tecNO_PERMISSION"),(11,10,0,"tecNO_PERMISSION"),
 (0,0,1,"tesSUCCESS"),(0,0,0,"tecNO_PERMISSION")]:
 r="tecNO_PERMISSION" if (close>mark if fix else close>=mark) else "tesSUCCESS"
 add("escrow_create_time",f"close={close} mark={mark} fix1571={fix}",r,exp)

# Finish condition presence vs ledger
for ledger,tx,valid,exp in [(0,0,0,"tesSUCCESS"),(1,1,1,"tesSUCCESS"),(1,1,0,"tecCRYPTOCONDITION_ERROR"),
 (0,1,1,"tecCRYPTOCONDITION_ERROR"),(1,0,0,"tecCRYPTOCONDITION_ERROR"),(1,2,1,"tecCRYPTOCONDITION_ERROR")]:
 # tx:0 absent 1 same 2 different
 r="tesSUCCESS" if (ledger==0 and tx==0) or (ledger==1 and tx==1 and valid) else "tecCRYPTOCONDITION_ERROR"
 add("finish_condition_presence",f"ledger={ledger} txCond={tx} valid={valid}",r,exp)
for cb,fb,exp in [(0,0,"tesSUCCESS"),(1,1,"tesSUCCESS"),(1,0,"temMALFORMED"),(0,1,"temMALFORMED")]:
 add("finish_preflight_pair",f"cond={cb} fulfillment={fb}","tesSUCCESS" if cb==fb else "temMALFORMED",exp)

# Transfer rate: locked=min(locked,current); if neither issuer and locked!=1
# final=amount/locked (exact rational model; C++ divideRound rounding noted).
for amt,locked,current,si,ri,exp in [
 (1000,Fraction(101,100),Fraction(101,100),0,0,"100000/101"),
 (1000,Fraction(102,100),Fraction(101,100),0,0,"100000/101"),
 (1000,Fraction(101,100),Fraction(102,100),0,0,"100000/101"),
 (1000,Fraction(1),Fraction(101,100),0,0,"1000"),
 (1000,Fraction(101,100),Fraction(101,100),1,0,"tecINTERNAL"),
 (1000,Fraction(101,100),Fraction(101,100),0,1,"1000"),
 (505,Fraction(101,100),Fraction(101,100),0,0,"500"),
 (100,Fraction(2),Fraction(2),0,0,"50"),
 (100,Fraction(1),Fraction(1),0,0,"100"),
]:
 eff=min(locked,current)
 if si: s="tecINTERNAL"
 else:
  final=Fraction(amt) if ri or eff==1 else Fraction(amt)/eff
  s=str(final.numerator) if final.denominator==1 else f"{final.numerator}/{final.denominator}"
 add("escrow_transfer_rate",f"amt={amt} locked={locked} current={current} senderIssuer={si} receiverIssuer={ri}",s,exp)

# Reserve: create needs balance>=reserve(owner+1); XRP also +amount.
# Model reserve(owner)=1000+200*owner explicit.
for bal,owner,amt,isxrp,exp in [
 (1200,0,0,1,"tesSUCCESS"),(1199,0,0,1,"tecINSUFFICIENT_RESERVE"),
 (2200,0,1000,1,"tesSUCCESS"),(2199,0,1000,1,"tecUNFUNDED"),
 (1400,1,0,1,"tesSUCCESS"),(1399,1,0,1,"tecINSUFFICIENT_RESERVE"),
 (1200,0,999999,0,"tesSUCCESS"),(1199,0,1,0,"tecINSUFFICIENT_RESERVE"),
 (10000,5,1000,1,"tesSUCCESS"),(3199,5,1000,1,"tecUNFUNDED"),
]:
 reserve=1000+200*(owner+1)
 r="tecINSUFFICIENT_RESERVE" if bal<reserve else ("tecUNFUNDED" if isxrp and bal<reserve+amt else "tesSUCCESS")
 add("escrow_reserve",f"bal={bal} owner={owner} amt={amt} xrp={isxrp} reserve={reserve}",r,exp)
for before,delta,exp in [(0,1,1),(5,1,6),(1,-1,0),(5,-1,4)]:
 add("owner_count_delta",f"before={before} delta={delta}",before+delta,exp)

# PayChan create preflight + cancelAfter fix (after(close,cancel) reject)
for amt,srcdst,pk,exp in [(100,0,1,"tesSUCCESS"),(0,0,1,"temBAD_AMOUNT"),(-1,0,1,"temBAD_AMOUNT"),
 (100,1,1,"temDST_IS_SRC"),(100,0,0,"temMALFORMED"),(1,0,1,"tesSUCCESS")]:
 r="temBAD_AMOUNT" if amt<=0 else ("temDST_IS_SRC" if srcdst else ("temMALFORMED" if not pk else "tesSUCCESS"))
 add("paychan_create_preflight",f"amt={amt} srcEqDst={srcdst} pkType={pk}",r,exp)
for close,can,fix,exp in [(9,10,1,"tesSUCCESS"),(10,10,1,"tesSUCCESS"),(11,10,1,"tecEXPIRED"),
 (11,10,0,"tesSUCCESS"),(100,None,1,"tesSUCCESS")]:
 r="tecEXPIRED" if fix and can is not None and close>can else "tesSUCCESS"
 add("paychan_create_cancelafter",f"close={close} cancel={can} fix={fix}",r,exp)
for delay,exp in [(0,"tesSUCCESS"),(1,"tesSUCCESS"),(3600,"tesSUCCESS"),(4294967295,"tesSUCCESS")]:
 add("paychan_settle_delay_no_bound",f"settleDelay={delay}","tesSUCCESS" if 0<=delay<=4294967295 else "temMALFORMED",exp)

# Fund/claim expiry touch: close>=cancel or >=expiration closes (before permission)
for now,can,expn,exp in [(9,10,None,"open"),(10,10,None,"close"),(11,10,None,"close"),
 (9,None,10,"open"),(10,None,10,"close"),(100,None,None,"open"),(10,20,10,"close"),(10,10,20,"close")]:
 r="close" if (can is not None and now>=can) or (expn is not None and now>=expn) else "open"
 add("paychan_expiry_touch",f"now={now} cancel={can} expiration={expn}",r,exp)
# Fund extend: minExp=now+delay; if existing<minExp minExp=existing; extend<minExp reject
for now,delay,existing,extend,exp in [
 (100,50,None,150,"tesSUCCESS"),(100,50,None,149,"temBAD_EXPIRATION"),
 (100,50,120,120,"tesSUCCESS"),(100,50,120,119,"temBAD_EXPIRATION"),
 (100,50,120,130,"tesSUCCESS"),(100,50,200,160,"tesSUCCESS"),
 (100,50,200,149,"temBAD_EXPIRATION"),(100,0,None,100,"tesSUCCESS"),
 (100,50,200,180,"tesSUCCESS"),(100,50,110,110,"tesSUCCESS"),
]:
 minExp=now+delay
 if existing is not None and existing<minExp: minExp=existing
 r="temBAD_EXPIRATION" if extend<minExp else "tesSUCCESS"
 add("paychan_fund_extend",f"now={now} delay={delay} existing={existing} extend={extend} minExp={minExp}",r,exp)
for actor,exp in [("owner","tesSUCCESS"),("dst","tecNO_PERMISSION"),("third","tecNO_PERMISSION")]:
 add("paychan_fund_actor",f"actor={actor}","tesSUCCESS" if actor=="owner" else "tecNO_PERMISSION",exp)

# Claim preflight
for bal,amt,close,renew,sig,pk,exp in [
 (100,100,0,0,1,1,"tesSUCCESS"),(101,100,0,0,1,1,"temBAD_AMOUNT"),
 (0,None,0,0,0,0,"temBAD_AMOUNT"),(None,0,0,0,0,0,"temBAD_AMOUNT"),
 (100,None,1,1,0,0,"temMALFORMED"),(100,None,0,0,1,0,"temMALFORMED"),
 (None,None,1,0,0,0,"tesSUCCESS"),(50,100,0,0,1,1,"tesSUCCESS"),
 (100,50,0,0,0,0,"temBAD_AMOUNT"),(-1,None,0,0,0,0,"temBAD_AMOUNT"),
]:
 def claim_pre(bal,amt,close,renew,sig,pk):
  if bal is not None and bal<=0: return "temBAD_AMOUNT"
  if amt is not None and amt<=0: return "temBAD_AMOUNT"
  if bal is not None and amt is not None and bal>amt: return "temBAD_AMOUNT"
  if close and renew: return "temMALFORMED"
  if sig and not (pk and bal is not None): return "temMALFORMED"
  return "tesSUCCESS"
 add("paychan_claim_preflight",f"bal={bal} amt={amt} close={close} renew={renew} sig={sig} pk={pk}",
     claim_pre(bal,amt,close,renew,sig,pk),exp)
# Auth message CLM\0 + 32B channel + u64 BE drops
for chan_byte,amt,exphex in [(0,0,"434c4d00"+"00"*40),(1,100,"434c4d00"+"01"*32+"0000000000000064"),
 (255,1000000,"434c4d00"+"ff"*32+"00000000000f4240"),(16,42,"434c4d00"+"10"*32+"000000000000002a")]:
 msg=b"CLM\x00"+bytes([chan_byte])*32+amt.to_bytes(8,"big")
 add("paychan_auth_message",f"chanByte={chan_byte} amt={amt}",f"len={len(msg)} hex={msg.hex()}",
     f"len=44 hex={exphex}")
for pktyp,sigvalid,exp in [(1,1,"tesSUCCESS"),(1,0,"temBAD_SIGNATURE"),(0,1,"temMALFORMED"),(0,0,"temMALFORMED")]:
 add("paychan_sig_predicate",f"pkType={pktyp} sigValid={sigvalid}",
     "temMALFORMED" if not pktyp else ("tesSUCCESS" if sigvalid else "temBAD_SIGNATURE"),exp)
# Claim apply
for actor,sig,pkmatch,req,chanbal,funds,exp in [
 ("dst",1,1,100,0,1000,"tesSUCCESS"),("dst",0,0,100,0,1000,"temBAD_SIGNATURE"),
 ("src",0,0,100,0,1000,"tesSUCCESS"),("third",1,1,100,0,1000,"tecNO_PERMISSION"),
 ("dst",1,0,100,0,1000,"temBAD_SIGNER"),("dst",1,1,1001,0,1000,"tecUNFUNDED_PAYMENT"),
 ("dst",1,1,100,100,1000,"tecUNFUNDED_PAYMENT"),("dst",1,1,99,100,1000,"tecUNFUNDED_PAYMENT"),
 ("dst",1,1,1000,999,1000,"tesSUCCESS"),("src",1,0,100,0,1000,"temBAD_SIGNER"),
 ("dst",0,0,None,0,1000,"absent_balance_ok"),("src",0,0,None,0,1000,"absent_balance_ok"),
 ("third",0,0,None,0,1000,"tecNO_PERMISSION"),
]:
 def claim_apply(actor,sig,pkmatch,req,chanbal,funds):
  if req is None: return "absent_balance_ok" if actor in ("src","dst") else "tecNO_PERMISSION"
  if actor not in ("src","dst"): return "tecNO_PERMISSION"
  if actor=="dst" and not sig: return "temBAD_SIGNATURE"
  if sig and not pkmatch: return "temBAD_SIGNER"
  if req>funds or req<=chanbal: return "tecUNFUNDED_PAYMENT"
  return "tesSUCCESS"
 add("paychan_claim_apply",f"actor={actor} sig={sig} pkMatch={pkmatch} req={req} chanBal={chanbal} funds={funds}",
     claim_apply(actor,sig,pkmatch,req,chanbal,funds),exp)
for req,chanbal,exp in [(100,0,100),(100,30,70),(1000,999,1),(51,50,1)]:
 add("paychan_claim_delta",f"req={req} chanBal={chanbal}",req-chanbal,exp)
# Renew/close
for actor,exp in [("src","tesSUCCESS"),("dst","tecNO_PERMISSION"),("third","tecNO_PERMISSION")]:
 add("paychan_renew_actor",f"actor={actor}","tesSUCCESS" if actor=="src" else "tecNO_PERMISSION",exp)
for actor,bal,amt,now,delay,curexp,exp in [
 ("dst",0,1000,100,50,None,"close_now"),("src",1000,1000,100,50,None,"close_now"),
 ("src",0,1000,100,50,None,"expire=150"),("src",0,1000,100,50,200,"expire=150"),
 ("src",0,1000,100,50,120,"expire=120"),("src",0,1000,100,50,150,"expire=150"),
 ("src",500,1000,0,0,None,"expire=0"),("dst",1000,1000,100,50,120,"close_now"),
]:
 if actor=="dst" or bal==amt: r="close_now"
 else:
  settle=now+delay
  r=f"expire={settle if curexp is None or curexp>settle else curexp}"
 add("paychan_close",f"actor={actor} bal={bal} amt={amt} now={now} delay={delay} curExp={curexp}",r,exp)
for amt,bal,exp in [(1000,0,1000),(1000,300,700),(1000,1000,0),(5,5,0),(100,99,1)]:
 add("paychan_close_refund",f"amt={amt} bal={bal}",amt-bal,exp)
# Flags
for flags,fix,exp in [(0,1,"ok"),(0x10000,1,"renew"),(0x20000,1,"close"),(0x30000,1,"temMALFORMED"),
 (1,1,"temINVALID_FLAG"),(1,0,"ok"),(0x40000,1,"temINVALID_FLAG"),
 (0x80000000,1,"ok"),(0x40000000,1,"ok"),(0xC0000000,1,"ok")]:
 # fix1543 mask=~(tfUniversal|tfRenew|tfClose); tfUniversal=0x80000000|0x40000000
 allowed=0x80000000|0x40000000|0x10000|0x20000
 if fix and flags & ~allowed: r="temINVALID_FLAG"
 elif flags&0x10000 and flags&0x20000: r="temMALFORMED"
 else: r="renew" if flags&0x10000 else ("close" if flags&0x20000 else "ok")
 add("paychan_claim_flags",f"flags=0x{flags:08x} fix1543={fix}",r,exp)

def main():
 failures=0; digests=[]; semantic=set()
 for i,(cat,inputs,result,expected) in enumerate(cases,1):
  ok=result==expected
  if not ok: failures+=1
  semantic.add((cat,inputs,str(result)))
  digest=hashlib.sha256(f"{i:03d}|{cat}|{inputs}|{result}".encode()).hexdigest()
  digests.append(digest)
  print(f"case {i:03d} {cat} inputs={inputs} result={result} expected={expected} "
        f"{'PASS' if ok else 'FAIL'} sha256={digest}")
 print(f"escrow_harness: cases={len(cases)} failures={failures} distinct_digests={len(set(digests))}")
 print(f"escrow_harness: distinct_vectors={len(semantic)}")
 assert failures==0, failures
 assert len(set(digests))==len(cases)
 assert len(semantic)==len(cases), (len(semantic),len(cases))
 assert len(cases)>=150
 print("escrow_harness: ALL CHECKS PASSED")
if __name__=="__main__": main()
