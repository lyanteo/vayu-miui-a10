#include <android/binder_ibinder.h>
#include <android/binder_parcel.h>
#include <stdint.h>
#include <stdio.h>
#include <link.h>

extern "C" void AIBinder_markVintfStability(AIBinder*);

static int loaded(struct dl_phdr_info* info, size_t, void*) {
  if (info->dlpi_name && info->dlpi_name[0]) printf("Loaded runtime: %s\n", info->dlpi_name);
  return 0;
}

static void* create(void* argument) { return argument; }
struct State { int destroyed = 0; int transactions = 0; };
static void destroy(void* state) { ++static_cast<State*>(state)->destroyed; }
static binder_status_t transaction(AIBinder* binder, transaction_code_t code, const AParcel* input, AParcel* output) {
  if (code != 1) return STATUS_UNKNOWN_TRANSACTION;
  int32_t small;
  int64_t large;
  bool flag;
  binder_status_t status = AParcel_readInt32(input, &small);
  if (status != STATUS_OK) return status;
  status = AParcel_readInt64(input, &large);
  if (status != STATUS_OK) return status;
  status = AParcel_readBool(input, &flag);
  if (status != STATUS_OK) return status;
  status = AParcel_writeInt64(output, large);
  if (status != STATUS_OK) return status;
  status = AParcel_writeBool(output, !flag);
  if (status != STATUS_OK) return status;
  status = AParcel_writeInt32(output, small + 1);
  if (status == STATUS_OK) ++static_cast<State*>(AIBinder_getUserData(binder))->transactions;
  return status;
}

extern "C" int main() {
  dl_iterate_phdr(loaded, nullptr);
  fflush(stdout);
  State state;
  AIBinder_Class* type = AIBinder_Class_define("vayu.compat.ExecutionTest", create, destroy, transaction);
  if (!type) return 1;
  AIBinder* binder = AIBinder_new(type, &state);
  if (!binder) return 2;
  AIBinder_markVintfStability(binder);
  if (AIBinder_isRemote(binder) || AIBinder_getUserData(binder) != &state) return 3;
  AIBinder_Weak* weak = AIBinder_Weak_new(binder);
  AIBinder* promoted = AIBinder_Weak_promote(weak);
  if (promoted != binder) return 5;
  AIBinder_decStrong(promoted);
  for (int32_t index = 0; index < 16; ++index) {
    AParcel* input = nullptr;
    AParcel* output = nullptr;
    const int64_t large = INT64_C(0x1234567800000000) + index;
    const bool flag = (index % 2) != 0;
    if (AIBinder_prepareTransaction(binder, &input) != STATUS_OK) return 6;
    if (AParcel_writeInt32(input, index) != STATUS_OK
      || AParcel_writeInt64(input, large) != STATUS_OK
      || AParcel_writeBool(input, flag) != STATUS_OK) return 7;
    if (AIBinder_transact(binder, 1, &input, &output, 0) != STATUS_OK || input || !output) return 8;
    int64_t actualLarge = 0;
    int32_t actualSmall = 0;
    bool actualFlag = false;
    if (AParcel_readInt64(output, &actualLarge) != STATUS_OK
      || AParcel_readBool(output, &actualFlag) != STATUS_OK
      || AParcel_readInt32(output, &actualSmall) != STATUS_OK
      || actualLarge != large || actualSmall != index + 1 || actualFlag == flag) return 9;
    AParcel_delete(output);
  }
  for (transaction_code_t code = 1; code <= 2; ++code) {
    AParcel* input = nullptr;
    AParcel* output = nullptr;
    if (AIBinder_prepareTransaction(binder, &input) != STATUS_OK) return 10;
    const binder_status_t status = AIBinder_transact(binder, code, &input, &output, 0);
    if (status == STATUS_OK || input || output
      || (code == 2 && status != STATUS_UNKNOWN_TRANSACTION)) return 11;
  }
  if (state.transactions != 16) return 12;
  AIBinder_decStrong(binder);
  if (state.destroyed != 1 || AIBinder_Weak_promote(weak) != nullptr) return 4;
  AIBinder_Weak_delete(weak);
  puts("16 local Parcel round trips, malformed/unknown transactions and weak lifetime passed");
  puts("Local AIBinder construction, VINTF stability marking and destruction passed");
  return 0;
}
