/* SPDX-License-Identifier: GPL-2.0 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "whisky_nt_feature.h"

int main(void)
{
    struct {
        unsigned count;
        struct whisky_feature_configuration records[4];
    } configurations = {4, {{7, 0x29, 123}, {7, 0x10, 234},
                              {8, 0x80, 345}, {UINT32_MAX, 0x20, 456}}};
    _Alignas(8) unsigned char subscription_data[36] = {0};
    struct whisky_feature_subscription subscription = {9, 2, 3, 0x123456789ULL};
    struct whisky_feature_configuration output, sentinel = {0xdead, 0xbeef, 0xcafe};
    struct whisky_feature_buffer buffers[3] = {0};
    unsigned empty = 0, two = 2;

    output = sentinel;
    assert(whisky_feature_validate_buffer(NULL, 0, 0) == 0);
    assert(whisky_feature_validate_buffer(NULL, 4, 0) == 0xc000000dU);
    assert(whisky_feature_query(buffers, 7, 2, &output) == 0xc000000dU);
    assert(!memcmp(&output, &sentinel, sizeof(output)));
    assert(whisky_feature_query(buffers, 7, 0, &output) == 0x80000022U);
    assert(!memcmp(&output, &sentinel, sizeof(output)));
    assert(!whisky_feature_validate_buffer(&configurations, sizeof(configurations), 0));
    assert(whisky_feature_validate_buffer((char *)&configurations + 1,
                                          sizeof(configurations) - 1, 0) == 0xc000000dU);
    assert(whisky_feature_validate_buffer(&configurations, sizeof(configurations) - 1, 0) == 0xc000000dU);
    buffers[0] = (struct whisky_feature_buffer){&configurations, sizeof(configurations)};
    assert(whisky_feature_query(buffers, 7, 0, &output) == 0);
    assert(output.feature_id == 7 && output.flags == 0x29 && output.variant_payload == 123);
    assert(whisky_feature_query(buffers, 8, 0, &output) == 0);
    assert(output.feature_id == 8 && output.flags == 0 && output.variant_payload == 345);
    assert(whisky_feature_query(buffers, 7, 1, &output) == 0xc0000225U);
    assert(output.feature_id == 7 && !output.flags && !output.variant_payload);
    assert(whisky_feature_query(buffers, UINT32_MAX, 0, &output) == 0);
    assert(output.variant_payload == 456);
    configurations.records[1].flags = 9;
    assert(whisky_feature_validate_buffer(&configurations, sizeof(configurations), 0) == 0xc000000dU);
    configurations.records[1].flags = 0x10;
    configurations.records[2].flags = 0x30;
    assert(whisky_feature_validate_buffer(&configurations, sizeof(configurations), 0) == 0xc000000dU);
    configurations.records[2].flags = 0x80;
    buffers[0] = (struct whisky_feature_buffer){&empty, sizeof(empty)};
    assert(whisky_feature_query(buffers, 9, 0, &output) == 0xc0000225U);
    memcpy(subscription_data, &two, 4);
    memcpy(subscription_data + 4, &subscription, 16);
    subscription.reporting_target += 1ULL << 32;
    memcpy(subscription_data + 20, &subscription, 16);
    assert(!whisky_feature_validate_buffer(subscription_data, sizeof(subscription_data), 1));
    buffers[2] = (struct whisky_feature_buffer){subscription_data, sizeof(subscription_data)};
    assert(whisky_feature_query(buffers, 9, 0, &output) == 0x117U);
    assert(output.feature_id == 9 && output.flags == 0x80 && !output.variant_payload);
    subscription.reporting_options++;
    memcpy(subscription_data + 4, &subscription, 16);
    assert(whisky_feature_validate_buffer(subscription_data, sizeof(subscription_data), 1) == 0xc000000dU);
    assert(whisky_feature_decode_id(0) == 0x447f3700U);
    puts("feature buffer semantics passed");
    return 0;
}
