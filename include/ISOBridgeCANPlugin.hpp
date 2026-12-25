/*******************************************************************************
** @file       ISOBridgeCANPlugin.hpp
** @brief      CAN driver that reaches the ISOBUS through an AgOpenGPS Teensy
**             ISOBridge over Ethernet (UDP port 9200, protocol "AC" v1).
** @copyright  The Open-Agriculture Developers
*******************************************************************************/
#pragma once

#include "isobus/hardware_integration/can_hardware_plugin.hpp"

#include <JuceHeader.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>

/// UDP CAN driver for the AgOpenGPS Teensy ISOBridge (same protocol as AOG-TaskController's).
/// The Teensy's IPv4 address is set in Configure CAN Hardware.
class ISOBridgeCANPlugin final : public isobus::CANHardwarePlugin
{
public:
	explicit ISOBridgeCANPlugin(const std::string &gatewayAddress);
	~ISOBridgeCANPlugin() override;

	std::string get_name() const override;
	bool get_is_valid() const override;
	void close() override;
	void open() override;
	bool read_frame(isobus::CANMessageFrame &canFrame) override;
	bool write_frame(const isobus::CANMessageFrame &canFrame) override;
	std::string get_last_error() const override;

	/// Sets the Teensy's IPv4 address. Takes effect at the next open().
	void set_gateway(const std::string &gatewayAddress);
	/// @returns The Teensy's IPv4 address, as typed
	std::string get_gateway() const;

private:
	bool send_hello_locked();
	bool send_packet_locked(std::uint8_t type, std::uint8_t count, const std::uint8_t *body, std::size_t bodySize);
	void send_keepalive_if_due_locked();
	void receive_datagram_locked();
	void close_socket_locked();

	std::unique_ptr<juce::DatagramSocket> socket;
	std::string gateway;
	mutable std::mutex mutex;
	std::deque<isobus::CANMessageFrame> receivedFrames;
	std::atomic_bool valid{ false };
	std::uint16_t txSequence = 0;
	std::chrono::steady_clock::time_point lastHello{};
	std::string lastError;
};
