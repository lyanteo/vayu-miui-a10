// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "core.h"
#include <android/hardware/light/2.0/ILight.h>

namespace vayu::light {

std::shared_ptr<Connector> makeNdkConnector();

class HidlAdapter final : public ::android::hardware::light::V2_0::ILight {
  public:
    explicit HidlAdapter(std::shared_ptr<Connector> connector);
    ::android::hardware::Return<::android::hardware::light::V2_0::Status> setLight(
            ::android::hardware::light::V2_0::Type type,
            const ::android::hardware::light::V2_0::LightState& state) override;
    ::android::hardware::Return<void> getSupportedTypes(getSupportedTypes_cb callback) override;

  private:
    Adapter adapter_;
};
}  // namespace vayu::light
