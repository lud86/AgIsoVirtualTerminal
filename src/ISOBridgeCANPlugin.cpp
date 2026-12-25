/*******************************************************************************
** @file       ISOBridgeCANPlugin.cpp
** @brief      CAN driver that reaches the ISOBUS through an AgOpenGPS Teensy
**             ISOBridge over Ethernet (UDP port 9200, protocol "AC" v1).
**             Same protocol and behaviour as the ISOBridge driver of
**             AOG-TaskController, on JUCE's DatagramSocket.
** @copyright  The Open-Agriculture Developers
*******************************************************************************/
#include "ISOBridgeCANPlugin.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <thread>

namespace
{
	constexpr int BRIDGE_PORT = 9200;
	constexpr std::uint8_t MAGIC_A = 'A';
	constexpr std::uint8_t MAGIC_C = 'C';
	constexpr std::uint8_t PROTOCOL_VERSION = 1;

	constexpr std::uint8_t TYPE_DATA = 1;
	constexpr std::uint8_t TYPE_HELLO = 2;
	constexpr std::uint8_t TYPE_HELLO_ACK = 3;
	constexpr std::uint8_t TYPE_BYE = 5;

	constexpr std::size_t HEADER_SIZE = 8;
	constexpr std::size_t FRAME_SIZE = 16;
	constexpr std::size_t HELLO_ACK_BODY_SIZE = 28;
	constexpr std::uint8_t MAX_FRAMES = 88;
	constexpr std::size_t MAX_PACKET = HEADER_SIZE + MAX_FRAMES * FRAME_SIZE;

	constexpr std::uint8_t CLIENT_TABLE_FULL = 0xFF;
	constexpr std::uint32_t EXTENDED_ID_FLAG = 0x80000000UL;
	constexpr std::uint32_t CAN_ID_MASK = 0x1FFFFFFFUL;

	constexpr auto KEEPALIVE_INTERVAL = std::chrono::seconds(1);
	constexpr auto HANDSHAKE_TIMEOUT = std::chrono::seconds(4);
	constexpr auto HELLO_RETRY_INTERVAL = std::chrono::milliseconds(250);
	constexpr int HANDSHAKE_POLL_MS = 5;
	constexpr auto EMPTY_READ_SLEEP = std::chrono::milliseconds(1);

	void put_u16(std::uint8_t *destination, std::uint16_t value)
	{
		destination[0] = static_cast<std::uint8_t>(value);
		destination[1] = static_cast<std::uint8_t>(value >> 8);
	}

	void put_u32(std::uint8_t *destination, std::uint32_t value)
	{
		for (int i = 0; i < 4; i++)
		{
			destination[i] = static_cast<std::uint8_t>(value >> (8 * i));
		}
	}

	std::uint32_t get_u32(const std::uint8_t *source)
	{
		return static_cast<std::uint32_t>(source[0]) |
		  (static_cast<std::uint32_t>(source[1]) << 8) |
		  (static_cast<std::uint32_t>(source[2]) << 16) |
		  (static_cast<std::uint32_t>(source[3]) << 24);
	}

	bool has_valid_header(const std::uint8_t *packet, int length)
	{
		return (length >= static_cast<int>(HEADER_SIZE)) && (MAGIC_A == packet[0]) && (MAGIC_C == packet[1]) && (PROTOCOL_VERSION == packet[2]);
	}

	bool is_ipv4(const std::string &address)
	{
		const juce::StringArray parts = juce::StringArray::fromTokens(juce::String(address), ".", "");
		if (4 != parts.size())
		{
			return false;
		}
		for (const auto &part : parts)
		{
			if (part.isEmpty() || !part.containsOnly("0123456789") || (part.getIntValue() > 255))
			{
				return false;
			}
		}
		return true;
	}
}

ISOBridgeCANPlugin::ISOBridgeCANPlugin(const std::string &gatewayAddress) :
  gateway(gatewayAddress)
{
}

ISOBridgeCANPlugin::~ISOBridgeCANPlugin()
{
	close();
}

std::string ISOBridgeCANPlugin::get_name() const
{
	return "AgOpenGPS ISOBridge (Ethernet)";
}

bool ISOBridgeCANPlugin::get_is_valid() const
{
	return valid.load();
}

std::string ISOBridgeCANPlugin::get_last_error() const
{
	std::lock_guard<std::mutex> lock(mutex);
	return lastError;
}

void ISOBridgeCANPlugin::set_gateway(const std::string &gatewayAddress)
{
	std::lock_guard<std::mutex> lock(mutex);
	gateway = gatewayAddress;
}

std::string ISOBridgeCANPlugin::get_gateway() const
{
	std::lock_guard<std::mutex> lock(mutex);
	return gateway;
}

bool ISOBridgeCANPlugin::send_packet_locked(std::uint8_t type, std::uint8_t count, const std::uint8_t *body, std::size_t bodySize)
{
	std::array<std::uint8_t, MAX_PACKET> packet{};
	if ((nullptr == socket) || (HEADER_SIZE + bodySize > packet.size()))
	{
		return false;
	}

	packet[0] = MAGIC_A;
	packet[1] = MAGIC_C;
	packet[2] = PROTOCOL_VERSION;
	packet[3] = type;
	put_u16(&packet[4], txSequence++);
	packet[6] = count;
	packet[7] = 0;
	if ((0 != bodySize) && (nullptr != body))
	{
		std::memcpy(packet.data() + HEADER_SIZE, body, bodySize);
	}

	const int size = static_cast<int>(HEADER_SIZE + bodySize);
	if (socket->write(juce::String(gateway), BRIDGE_PORT, packet.data(), size) != size)
	{
		lastError = "ISOBridge UDP send failed";
		return false;
	}
	return true;
}

bool ISOBridgeCANPlugin::send_hello_locked()
{
	// HELLO body v1: client kind, options, two reserved bytes, 16-byte client name.
	// Kind 1 identifies a PC-side application, options 0 disables sender echo.
	std::array<std::uint8_t, 20> body{};
	body[0] = 1;
	body[1] = 0;
	constexpr char CLIENT_NAME[] = "AgISOVirtualTerm";
	std::memcpy(body.data() + 4, CLIENT_NAME, std::min<std::size_t>(16, sizeof(CLIENT_NAME) - 1));
	const bool sent = send_packet_locked(TYPE_HELLO, 0, body.data(), body.size());
	if (sent)
	{
		lastHello = std::chrono::steady_clock::now();
	}
	return sent;
}

void ISOBridgeCANPlugin::send_keepalive_if_due_locked()
{
	// The keepalive is also how the bridge relearns this client after it reboots.
	if (std::chrono::steady_clock::now() - lastHello >= KEEPALIVE_INTERVAL)
	{
		send_hello_locked();
	}
}

void ISOBridgeCANPlugin::close_socket_locked()
{
	if (nullptr != socket)
	{
		socket->shutdown();
		socket.reset();
	}
}

void ISOBridgeCANPlugin::open()
{
	std::lock_guard<std::mutex> lock(mutex);
	if (valid)
	{
		return;
	}
	if (!is_ipv4(gateway))
	{
		lastError = "Invalid ISOBridge IPv4 address: \"" + gateway + "\". Set it in Configure CAN Hardware.";
		return;
	}

	socket = std::make_unique<juce::DatagramSocket>(false);
	if (!socket->bindToPort(0))
	{
		lastError = "Cannot bind the ISOBridge UDP socket";
		close_socket_locked();
		return;
	}

	// Sized for a full DATA packet: on Windows a datagram bigger than the buffer is an error.
	std::array<std::uint8_t, MAX_PACKET> buffer{};
	const auto deadline = std::chrono::steady_clock::now() + HANDSHAKE_TIMEOUT;
	while (std::chrono::steady_clock::now() < deadline)
	{
		if (!send_hello_locked())
		{
			break;
		}

		const auto retryAt = std::chrono::steady_clock::now() + HELLO_RETRY_INTERVAL;
		while (std::chrono::steady_clock::now() < retryAt)
		{
			if (1 != socket->waitUntilReady(true, HANDSHAKE_POLL_MS))
			{
				continue;
			}
			juce::String fromHost;
			int fromPort = 0;
			// A reset from a rebooting Teensy (Windows ICMP) reads as an error: keep trying
			const int length = socket->read(buffer.data(), static_cast<int>(buffer.size()), false, fromHost, fromPort);
			if ((length > 0) &&
			    (fromHost == juce::String(gateway)) &&
			    has_valid_header(buffer.data(), length) &&
			    (TYPE_HELLO_ACK == buffer[3]) &&
			    (length >= static_cast<int>(HEADER_SIZE + HELLO_ACK_BODY_SIZE)))
			{
				if (CLIENT_TABLE_FULL == buffer[HEADER_SIZE])
				{
					lastError = "ISOBridge refused client registration: client table full (4 clients).";
					close_socket_locked();
					return;
				}
				valid = true;
				lastError.clear();
				return;
			}
		}
	}

	close_socket_locked();
	if (lastError.empty())
	{
		lastError = "No HELLO_ACK from ISOBridge at " + gateway + ":9200. Check Teensy, Ethernet and UDP firewall.";
	}
}

void ISOBridgeCANPlugin::close()
{
	std::lock_guard<std::mutex> lock(mutex);
	if ((nullptr != socket) && valid)
	{
		send_packet_locked(TYPE_BYE, 0, nullptr, 0);
	}
	valid = false;
	receivedFrames.clear();
	close_socket_locked();
}

void ISOBridgeCANPlugin::receive_datagram_locked()
{
	if ((nullptr == socket) || (1 != socket->waitUntilReady(true, 0)))
	{
		return;
	}

	std::array<std::uint8_t, MAX_PACKET> packet{};
	juce::String fromHost;
	int fromPort = 0;
	const int length = socket->read(packet.data(), static_cast<int>(packet.size()), false, fromHost, fromPort);
	if ((length <= 0) || (fromHost != juce::String(gateway)) || !has_valid_header(packet.data(), length))
	{
		return; // No data, a transient error (Teensy rebooting) or someone else's datagram
	}

	const std::uint8_t type = packet[3];
	const std::uint8_t count = packet[6];
	if ((TYPE_HELLO_ACK == type) && (length >= static_cast<int>(HEADER_SIZE + HELLO_ACK_BODY_SIZE)))
	{
		// Not fatal: the next keepalive tries again, and a slot may have been freed by then.
		if (CLIENT_TABLE_FULL == packet[HEADER_SIZE])
		{
			lastError = "ISOBridge client table is full.";
		}
		return;
	}

	if ((TYPE_DATA != type) || (count > MAX_FRAMES) || (length != static_cast<int>(HEADER_SIZE + static_cast<std::size_t>(count) * FRAME_SIZE)))
	{
		return;
	}

	for (std::uint8_t i = 0; i < count; i++)
	{
		const std::uint8_t *entry = packet.data() + HEADER_SIZE + static_cast<std::size_t>(i) * FRAME_SIZE;
		const std::uint32_t identifier = get_u32(entry);
		const std::uint8_t dataLength = entry[4];
		if (dataLength > 8)
		{
			continue;
		}

		isobus::CANMessageFrame frame{};
		frame.timestamp_us = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
		frame.identifier = identifier & ~EXTENDED_ID_FLAG;
		frame.isExtendedFrame = (0 != (identifier & EXTENDED_ID_FLAG));
		frame.channel = 0;
		frame.dataLength = dataLength;
		std::memcpy(frame.data, entry + 8, dataLength);
		receivedFrames.push_back(frame);
	}
}

bool ISOBridgeCANPlugin::read_frame(isobus::CANMessageFrame &canFrame)
{
	{
		std::lock_guard<std::mutex> lock(mutex);
		if (!valid)
		{
			return false;
		}

		send_keepalive_if_due_locked();
		if (receivedFrames.empty())
		{
			receive_datagram_locked();
		}
		if (!receivedFrames.empty())
		{
			canFrame = receivedFrames.front();
			receivedFrames.pop_front();
			return true;
		}
	}

	// The socket is polled and the stack calls this in a tight loop.
	std::this_thread::sleep_for(EMPTY_READ_SLEEP);
	return false;
}

bool ISOBridgeCANPlugin::write_frame(const isobus::CANMessageFrame &canFrame)
{
	std::lock_guard<std::mutex> lock(mutex);
	if (!valid)
	{
		return false;
	}

	send_keepalive_if_due_locked();
	std::array<std::uint8_t, FRAME_SIZE> body{};
	const std::uint32_t identifier = (canFrame.identifier & CAN_ID_MASK) | (canFrame.isExtendedFrame ? EXTENDED_ID_FLAG : 0);
	put_u32(body.data(), identifier);
	body[4] = std::min<std::uint8_t>(canFrame.dataLength, 8);
	std::memcpy(body.data() + 8, canFrame.data, body[4]);
	return send_packet_locked(TYPE_DATA, 1, body.data(), body.size());
}
