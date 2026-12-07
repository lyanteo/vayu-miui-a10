#include <android/binder_ibinder.h>
#include <android/binder_parcel.h>
#include <stdio.h>

extern "C" void AIBinder_markVintfStability(AIBinder*);

static void* create(void* argument) { return argument; }
static void destroy(void* state) { ++*static_cast<int*>(state); }
static binder_status_t transaction(AIBinder*, transaction_code_t, const AParcel*, AParcel*) {
  return STATUS_UNKNOWN_TRANSACTION;
}

int main() {
  int destroyed = 0;
  AIBinder_Class* type = AIBinder_Class_define("vayu.compat.ExecutionTest", create, destroy, transaction);
  if (!type) return 1;
  AIBinder* binder = AIBinder_new(type, &destroyed);
  if (!binder) return 2;
  AIBinder_markVintfStability(binder);
  if (AIBinder_isRemote(binder) || AIBinder_getUserData(binder) != &destroyed) return 3;
  AIBinder_decStrong(binder);
  if (destroyed != 1) return 4;
  puts("Local AIBinder construction, VINTF stability marking and destruction passed");
  return 0;
}
