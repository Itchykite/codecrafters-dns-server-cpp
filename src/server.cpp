#include <iostream>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <vector>
#include <string>
#include <stdexcept>
#include <optional>
#include <array>
#include <variant>
#include <ranges>
#include <algorithm>

namespace dns
{
    struct BytePacketBuffer 
    {
        uint8_t buffer[512];
        size_t position = 0; 

        // Constructor to initialize buffer and position
        BytePacketBuffer() 
        {
            memset(buffer, 0, sizeof(buffer));
        }
        
        // Get the current position in the buffer
        uint16_t pos() const 
        {
            return position;
        }

        // Move the position forward by a specified number of steps
        void step(uint16_t steps) 
        {
            position += steps;
        }

        // Set the position to a specific value
        void seek(uint16_t pos) 
        {
            position = pos;
        }

        // Check if the end of the buffer has been reached
        std::optional<uint8_t>read()
        {
            if (position >= sizeof(buffer)) 
            {
                throw std::runtime_error("End of buffer");
            }

            return buffer[position++];
        }

        // Get a byte at a specific position without changing the current position
        std::optional<uint8_t> get(uint16_t pos) const 
        {
            if (pos >= sizeof(buffer)) 
            {
                throw std::runtime_error("End of buffer");
            }

            return buffer[pos];
        }

        // Get a range of bytes from the buffer into a destination array
        std::optional<uint8_t> get_range(uint16_t start, uint16_t len, uint8_t* dest) const 
        {
            if (start + len > sizeof(buffer)) 
            {
                throw std::runtime_error("End of buffer");
            }

            memcpy(dest, buffer + start, len);
            return len;
        }

        // Read a 16-bit unsigned integer from the buffer
        std::optional<uint16_t> read_u16()
        {
            auto b1 = read();
            auto b2 = read();
            if (!b1 || !b2) return std::nullopt;
            return (static_cast<uint16_t>(*b1) << 8) | static_cast<uint16_t>(*b2);
        }

        // Read a 32-bit unsigned integer from the buffer
        std::optional<uint32_t> read_u32()
        {
            auto b1 = read();
            auto b2 = read();
            auto b3 = read();
            auto b4 = read();
            if (!b1 || !b2 || !b3 || !b4) return std::nullopt;
            return (static_cast<uint32_t>(*b1) << 24) | (static_cast<uint32_t>(*b2) << 16) |
                   (static_cast<uint32_t>(*b3) << 8) | static_cast<uint32_t>(*b4);
        }

        // Read a domain name (QName) from the buffer
        void read_qname(std::string& out)
        {
            uint16_t pos = position;
            bool jumped = false;
            const int max_jumps = 5;
            int jumps = 0;

            while (true)
            {
                if (jumps > max_jumps)
                {
                    throw std::runtime_error("Limit of 5 jumps exceeded");
                }

                auto len_opt = get(pos);
                if (!len_opt) 
                {
                    throw std::runtime_error("End of buffer");
                }
                uint8_t len = *len_opt;

                if ((len & 0xC0) == 0xC0)
                {
                    if (!jumped)
                    {
                        seek(pos + 2);
                    }

                    auto b2_opt = get(pos + 1);
                    if (!b2_opt) 
                    {
                        throw std::runtime_error("End of buffer");
                    }
                    uint8_t b2 = *b2_opt;
                    uint16_t offset = (static_cast<uint16_t>(len) ^ 0xC0) << 8 | b2;
                    pos = (static_cast<size_t>(offset));

                    jumped = true;
                    jumps += 1;

                    continue;
                }
                else 
                {

                    if (len == 0) 
                    {
                        pos += 1;
                        break;
                    }
                
                    pos += 1; 

                    if (!out.empty()) 
                    {
                        out.push_back('.');
                    }

                    std::vector<uint8_t> str_buffer(len);
                    if (!get_range(pos, len, str_buffer.data())) 
                    {
                        throw std::runtime_error("End of buffer");
                    }
                    out.append(reinterpret_cast<char*>(str_buffer.data()), len);

                    pos += static_cast<size_t>(len);
                }

            }


            if (!jumped)
            {
                seek(pos);
            }
        }

        void write(uint8_t val)
        {
            if (position >= sizeof(buffer)) 
            {
                throw std::runtime_error("End of buffer");
            }

            buffer[position] = val;
            position += 1;
        }

        void write_u8(uint8_t val)
        {
            write(val);
        }

        void write_u16(uint16_t val)
        {
            write((val >> 8) & 0xFF);
            write(val & 0xFF);
        }

        void write_u32(uint32_t val)
        {
            write((val >> 24) & 0xFF);
            write((val >> 16) & 0xFF);
            write((val >> 8) & 0xFF);
            write(val & 0xFF);
        }

        void write_qname(const std::string& qname)
        {
            for (const auto& label : qname | std::views::split('.'))
            {
                auto len = std::ranges::distance(label);
                
                if (len == 0) 
                {
                    continue;
                }

                if (len > 0x3F) 
                {
                    throw std::runtime_error("Single label exceeds 63 characters");
                }

                write_u8(static_cast<uint8_t>(len));
                for (char c : label) 
                {
                    write_u8(static_cast<uint8_t>(c));
                }
            }
            write_u8(0);
        }

        void set(size_t pos, uint8_t val)
        {
            buffer[pos] = val;
        }

        void set_u16(size_t pos, uint16_t val)
        {
            set(pos, (val >> 8) & 0xFF);
            set(pos + 1, val & 0xFF);
        }
    };

    namespace header 
    { 
        // DNS Result Codes
        enum class ResultCode
        {
            NOERROR = 0,
            FORMERR = 1,
            SERVFAIL = 2,
            NXDOMAIN = 3,
            NOTIMP = 4,
            REFUSED = 5 
        };

        // Convert numeric code to ResultCode enum
        std::optional<ResultCode> from_num(uint8_t num)
        {
            switch (num)
            {
                case 0: return ResultCode::NOERROR;
                case 1: return ResultCode::FORMERR;
                case 2: return ResultCode::SERVFAIL;
                case 3: return ResultCode::NXDOMAIN;
                case 4: return ResultCode::NOTIMP;
                case 5: return ResultCode::REFUSED;
                default: return std::nullopt;
            }
        }

        struct DnsHeader
        {
            std::optional<uint16_t> id;
            
            bool recursion_desired;
            bool truncated_message;
            bool authoritative_answer;
            uint8_t opcode;
            bool response;

            ResultCode rescode;
            bool checking_disabled;
            bool authed_data;
            bool z;
            bool recursion_available;

            std::optional<uint16_t> questions;
            std::optional<uint16_t> answers;
            std::optional<uint16_t> authoritative_entries;
            std::optional<uint16_t> resource_entries;

            ////////////////////////////////////
    
            DnsHeader() : id(0), recursion_desired(false), truncated_message(false),
                          authoritative_answer(false), opcode(0), response(false),
                          rescode(ResultCode::NOERROR), checking_disabled(false),
                          authed_data(false), z(false), recursion_available(false),
                          questions(0), answers(0), authoritative_entries(0),
                          resource_entries(0) {}

            void read(BytePacketBuffer& buffer)
            {
                id = buffer.read_u16();
            
                auto flags_opt = buffer.read_u16();
                if (!flags_opt) 
                {
                    throw std::runtime_error("End of buffer");
                }
                uint16_t flags = *flags_opt;
                uint8_t a = static_cast<uint8_t>(flags >> 8);
                uint8_t b = static_cast<uint8_t>(flags & 0xFF);

                recursion_desired = (a & (1 << 0)) > 0;
                truncated_message = (a & (1 << 1)) > 0;
                authoritative_answer = (a & (1 << 2)) > 0;
                opcode = (a >> 3) & 0x0F;
                response = (a & (1 << 7)) > 0;

                auto rescode_opt = from_num(static_cast<uint8_t>(b & 0x0F)); 
                if (!rescode_opt) 
                {
                    throw std::runtime_error("Invalid response code");
                }
                rescode = *rescode_opt;
                checking_disabled = (b & (1 << 4)) > 0;
                authed_data = (b & (1 << 5)) > 0;
                z = (b & (1 << 6)) > 0;
                recursion_available = (b & (1 << 7)) > 0;

                questions = buffer.read_u16();
                answers = buffer.read_u16();
                authoritative_entries = buffer.read_u16();
                resource_entries = buffer.read_u16();
            }

            void write(BytePacketBuffer& buffer) const
            {
                buffer.write_u16(id.value_or(0));

                uint8_t flags_a = 0;
                flags_a |= (recursion_desired ? 1 : 0) << 0;
                flags_a |= (opcode & 0x0F) << 3;
                flags_a |= (authoritative_answer ? 1 : 0) << 2;
                flags_a |= (truncated_message ? 1 : 0) << 1;
                flags_a |= (response ? 1 : 0) << 7;

                buffer.write_u8(flags_a);

                uint8_t flags_b = 0;
                flags_b |= (recursion_available ? 1 : 0) << 7;
                flags_b |= (z ? 1 : 0) << 6;
                flags_b |= (authed_data ? 1 : 0) << 5;
                flags_b |= (checking_disabled ? 1 : 0) << 4;
                flags_b |= static_cast<uint8_t>(rescode) & 0x0F;

                buffer.write_u8(flags_b);

                buffer.write_u16(questions.value_or(0));
                buffer.write_u16(answers.value_or(0));
                buffer.write_u16(authoritative_entries.value_or(0));
                buffer.write_u16(resource_entries.value_or(0));
            }
        };        
    } // namespace header

    namespace question 
    {
        // DNS Query Types
        enum class QueryType
        {
            UNKNOWN = 0xFF,
            A = 1, 
            NS = 2,
            CNAME = 5,
            MX = 15,
            AAAA = 28
        };

        // Convert QueryType enum to numeric code
        uint16_t to_num(QueryType qt)
        {
            switch (qt)
            {
                case QueryType::A: return 1;
                case QueryType::NS: return 2;
                case QueryType::CNAME: return 5;
                case QueryType::MX: return 15;
                case QueryType::AAAA: return 28;
                default: return 0xFF;
            }
        }

        // Convert numeric code to QueryType enum
        QueryType from_num(uint16_t num)
        {
            switch (num)
            {
                case 1: return QueryType::A;
                case 2: return QueryType::NS;
                case 5: return QueryType::CNAME;
                case 15: return QueryType::MX;
                case 28: return QueryType::AAAA;
                default: return QueryType::UNKNOWN;
            }
        }

        struct DnsQuestion 
        {
            std::string name;
            std::optional<QueryType> qtype;

            DnsQuestion(std::string name, QueryType qtype) : name(name), qtype(qtype) {}      

            void read(BytePacketBuffer& buffer) 
            {
                buffer.read_qname(name);
                auto qt_opt = buffer.read_u16();
                if (!qt_opt) 
                {
                    throw std::runtime_error("End of buffer");
                }
                qtype = from_num(*qt_opt);
                (void)buffer.read_u16();
            }

            void write(BytePacketBuffer& buffer) const  
            {
                buffer.write_qname(name);
                
                uint16_t qt = to_num(qtype.value_or(QueryType::UNKNOWN));
                buffer.write_u16(qt);
                buffer.write_u16(1);
            }
        };
    } // namespace question
    
    namespace record 
    {
        struct DnsRecordUnknown
        {
            std::string domain;
            uint16_t qtype;
            uint16_t data_len;
            uint32_t ttl;
        };

        struct DnsRecordA 
        {
            std::string domain;
            std::array<uint8_t, 4> addr;
            uint32_t ttl;
        };

        struct DnsRecordNS
        {
            std::string domain;
            std::string host;
            uint32_t ttl;
        };

        struct DnsRecordCNAME
        {
            std::string domain;
            std::string host;
            uint32_t ttl;
        };

        struct DnsRecordMX
        {
            std::string domain;
            uint16_t priority;
            std::string host;
            uint32_t ttl;
        };

        struct DnsRecordAAAA
        {
            std::string domain;
            std::array<uint8_t, 16> addr;
            uint32_t ttl;
        };
            
        using DnsRecordVariant = std::variant<DnsRecordUnknown, DnsRecordA, DnsRecordNS, DnsRecordCNAME, DnsRecordMX, DnsRecordAAAA>;

        struct DnsRecord
        {
            DnsRecordVariant value;
            
            static std::optional<DnsRecord> read(BytePacketBuffer& buffer)
            {
                std::string domain;
                buffer.read_qname(domain);

                auto qtype_num_opt = buffer.read_u16();
                auto class_opt = buffer.read_u16(); 
                auto ttl_opt = buffer.read_u32();
                auto data_len_opt = buffer.read_u16();

                if (!qtype_num_opt || !class_opt || !ttl_opt || !data_len_opt) 
                {
                    throw std::runtime_error("Failed to read record header");
                }

                uint16_t qtype_num = *qtype_num_opt;
                uint32_t ttl = *ttl_opt;
                uint16_t data_len = *data_len_opt;

                question::QueryType qtype = question::from_num(qtype_num);

                switch (qtype)
                {
                    case question::QueryType::A:
                    {
                        auto raw_addr_opt = buffer.read_u32();
                        if (!raw_addr_opt) throw std::runtime_error("End of buffer for A record");
                        uint32_t raw_addr = *raw_addr_opt;
                        std::array<uint8_t, 4> addr = 
                        {
                            static_cast<uint8_t>((raw_addr >> 24) & 0xFF),
                            static_cast<uint8_t>((raw_addr >> 16) & 0xFF),
                            static_cast<uint8_t>((raw_addr >> 8) & 0xFF),
                            static_cast<uint8_t>(raw_addr & 0xFF)
                        };
                        DnsRecord rec;
                        rec.value = DnsRecordA{domain, addr, ttl};
                        return rec;
                    }
                    case question::QueryType::AAAA:
                    {
                        std::array<uint8_t, 16> addr;
                        if (!buffer.get_range(buffer.pos(), 16, addr.data())) 
                        {
                            throw std::runtime_error("End of buffer for AAAA record");
                        }
                        buffer.step(16);
                        DnsRecord rec;
                        rec.value = DnsRecordAAAA{domain, addr, ttl};
                        return rec;
                    }
                    case question::QueryType::NS:
                    {
                        std::string host;
                        buffer.read_qname(host);
                        DnsRecord rec;
                        rec.value = DnsRecordNS{domain, host, ttl};
                        return rec;
                    }
                    case question::QueryType::CNAME:
                    {
                        std::string host;
                        buffer.read_qname(host);
                        DnsRecord rec;
                        rec.value = DnsRecordCNAME{domain, host, ttl};
                        return rec;
                    }
                    case question::QueryType::MX:
                    {
                        auto priority_opt = buffer.read_u16();
                        if (!priority_opt) throw std::runtime_error("End of buffer for MX record");
                        std::string host;
                        buffer.read_qname(host);
                        DnsRecord rec;
                        rec.value = DnsRecordMX{domain, *priority_opt, host, ttl};
                        return rec;
                    }
                    default:
                    {
                        buffer.step(data_len);
                        DnsRecord rec;
                        rec.value = DnsRecordUnknown{domain, qtype_num, data_len, ttl};
                        return rec;
                    }
                }
            }

            size_t write(BytePacketBuffer& buffer) const 
            {
                size_t start_pos = buffer.pos();

                std::visit([&buffer](const auto& rec) 
                {
                    buffer.write_qname(rec.domain);

                    if constexpr (std::is_same_v<decltype(rec), const DnsRecordA&>) 
                    {
                        buffer.write_u16(question::to_num(question::QueryType::A));
                        buffer.write_u16(1);
                        buffer.write_u32(rec.ttl);
                        buffer.write_u16(4);
                        uint32_t raw_addr = (static_cast<uint32_t>(rec.addr[0]) << 24) |
                                            (static_cast<uint32_t>(rec.addr[1]) << 16) |
                                            (static_cast<uint32_t>(rec.addr[2]) << 8) |
                                            static_cast<uint32_t>(rec.addr[3]);
                        buffer.write_u32(raw_addr);
                    } 
                    else if constexpr (std::is_same_v<decltype(rec), const DnsRecordNS&>)
                    {
                        buffer.write_u16(question::to_num(question::QueryType::NS));
                        buffer.write_u16(1);
                        buffer.write_u32(rec.ttl);

                        size_t len_pos = buffer.pos();
                        buffer.write_u16(0);

                        buffer.write_qname(rec.host);

                        size_t size = buffer.pos() - (len_pos + 2);
                        buffer.set_u16(len_pos, static_cast<uint16_t>(size));
                    }
                    else if constexpr (std::is_same_v<decltype(rec), const DnsRecordCNAME&>)
                    {
                        buffer.write_u16(question::to_num(question::QueryType::CNAME));
                        buffer.write_u16(1);
                        buffer.write_u32(rec.ttl);

                        size_t len_pos = buffer.pos();
                        buffer.write_u16(0);

                        buffer.write_qname(rec.host);

                        size_t size = buffer.pos() - (len_pos + 2);
                        buffer.set_u16(len_pos, static_cast<uint16_t>(size));
                    }
                    else if constexpr (std::is_same_v<decltype(rec), const DnsRecordMX&>)
                    {
                        buffer.write_u16(question::to_num(question::QueryType::MX));
                        buffer.write_u16(1);
                        buffer.write_u32(rec.ttl);

                        size_t len_pos = buffer.pos();
                        buffer.write_u16(0);

                        buffer.write_u16(rec.priority);
                        buffer.write_qname(rec.host);

                        size_t size = buffer.pos() - (len_pos + 2);
                        buffer.set_u16(len_pos, static_cast<uint16_t>(size));
                    }
                    else if constexpr (std::is_same_v<decltype(rec), const DnsRecordAAAA&>)
                    {
                        buffer.write_u16(question::to_num(question::QueryType::AAAA));
                        buffer.write_u16(1);
                        buffer.write_u32(rec.ttl);
                        buffer.write_u16(16);
                        
                        for (size_t i = 0; i < 4; i++) 
                        {
                            uint32_t part = (static_cast<uint32_t>(rec.addr[i * 4]) << 24) |
                                            (static_cast<uint32_t>(rec.addr[i * 4 + 1]) << 16) |
                                            (static_cast<uint32_t>(rec.addr[i * 4 + 2]) << 8) |
                                            static_cast<uint32_t>(rec.addr[i * 4 + 3]);
                            buffer.write_u32(part);
                        }
                    }
                    else if constexpr (std::is_same_v<decltype(rec), const DnsRecordUnknown&>) 
                    {
                        buffer.write_u16(rec.qtype);
                        buffer.write_u16(1);
                        buffer.write_u32(rec.ttl);
                        buffer.write_u16(rec.data_len);
                        for (uint16_t i = 0; i < rec.data_len; i++) 
                        {
                            buffer.write_u8(0);
                        }
                    }
                }, value);

                return buffer.pos() - start_pos;
            }   
        };
    } // namespace record 

    namespace packet 
    {
        struct DnsPacket 
        {
            header::DnsHeader header;
            std::vector<question::DnsQuestion> questions;
            std::vector<record::DnsRecord> answers;
            std::vector<record::DnsRecord> authorities;
            std::vector<record::DnsRecord> resources;

            DnsPacket() : header(), questions(), answers(), authorities(), resources() {}

            static std::optional<DnsPacket> from_buffer(BytePacketBuffer& buffer)
            {   
                DnsPacket result;

                result.header.read(buffer);

                for (size_t i = 0; i < result.header.questions.value_or(0); i++)
                {
                    question::DnsQuestion q("", question::QueryType::UNKNOWN);
                    q.read(buffer);
                    result.questions.push_back(q);
                }

                for (size_t i = 0; i < result.header.answers.value_or(0); i++)
                {
                    auto rec_opt = record::DnsRecord::read(buffer);
                    if (!rec_opt) 
                    {
                        throw std::runtime_error("Failed to read DNS record");
                    }
                    result.answers.push_back(*rec_opt);
                }

                for (size_t i = 0; i < result.header.authoritative_entries.value_or(0); i++)
                {
                    auto rec_opt = record::DnsRecord::read(buffer);
                    if (!rec_opt) 
                    {
                        throw std::runtime_error("Failed to read DNS record");
                    }
                    result.authorities.push_back(*rec_opt);
                }

                for (size_t i = 0; i < result.header.resource_entries.value_or(0); i++)
                {
                    auto rec_opt = record::DnsRecord::read(buffer);
                    if (!rec_opt) 
                    {
                        throw std::runtime_error("Failed to read DNS record");
                    }
                    result.resources.push_back(*rec_opt);
                }

                return result;
            }

            void write(BytePacketBuffer& buffer)
            {
                header.questions = static_cast<uint16_t>(questions.size());
                header.answers = static_cast<uint16_t>(answers.size());
                header.authoritative_entries = static_cast<uint16_t>(authorities.size());
                header.resource_entries = static_cast<uint16_t>(resources.size());

                header.write(buffer);

                for (const auto& q : questions) 
                {
                    q.write(buffer);
                }
            
                for (const auto& rec : answers) 
                {
                    rec.write(buffer);
                }

                for (const auto& rec : authorities) 
                {
                    rec.write(buffer);
                }

                for (const auto& rec : resources) 
                {
                    rec.write(buffer);
                }
            }

            
        };
    } // namespace packet
} // namespace dns

dns::packet::DnsPacket forward_query(const std::string& resolver_address, dns::packet::DnsPacket& query_packet)
{
    int forward_socket = socket(AF_INET, SOCK_DGRAM, 0);
    if (forward_socket < 0) 
    {
        throw std::runtime_error("Failed to create socket for forwarding");
    }

    size_t colon_pos = resolver_address.find(':');
    if (colon_pos == std::string::npos) 
    {
        close(forward_socket);
        throw std::runtime_error("Invalid resolver address format");
    }

    std::string resolver_ip = resolver_address.substr(0, colon_pos);
    int resolver_port = std::stoi(resolver_address.substr(colon_pos + 1));

    sockaddr_in resolver_addr = {};
    resolver_addr.sin_family = AF_INET;
    resolver_addr.sin_port = htons(resolver_port);
    if (inet_pton(AF_INET, resolver_ip.c_str(), &resolver_addr.sin_addr) <= 0) 
    {
        close(forward_socket);
        throw std::runtime_error("Invalid resolver IP address");
    }

    dns::BytePacketBuffer send_buffer;
    query_packet.write(send_buffer);

    if (sendto(forward_socket, send_buffer.buffer, send_buffer.position, 0, reinterpret_cast<struct sockaddr*>(&resolver_addr), sizeof(resolver_addr)) < 0) 
    {
        close(forward_socket);
        throw std::runtime_error("Failed to send query to resolver");
    }

    char recv_buffer_char[512];
    int bytes_received = recvfrom(forward_socket, recv_buffer_char, sizeof(recv_buffer_char), 0, nullptr, nullptr);
    if (bytes_received < 0) 
    {
        close(forward_socket);
        throw std::runtime_error("Failed to receive response from resolver");
    }

    close(forward_socket);

    dns::BytePacketBuffer recv_buffer;
    memcpy(recv_buffer.buffer, recv_buffer_char, bytes_received);

    auto response_packet_opt = dns::packet::DnsPacket::from_buffer(recv_buffer);
    if (!response_packet_opt) 
    {
        throw std::runtime_error("Failed to parse response from resolver");
    }

    return *response_packet_opt;
}

int main(int argc, char* argv[]) 
{
    std::cout << std::unitbuf;
    std::cerr << std::unitbuf;

    setbuf(stdout, NULL);

    std::cout << "Logs from your program will appear here!" << std::endl;

    std::string resolver_address_str;
    if (argc > 2 && std::string(argv[1]) == "--resolver") 
    {
        resolver_address_str = argv[2];
    } 

    int udpSocket;
    struct sockaddr_in clientAddress;

    udpSocket = socket(AF_INET, SOCK_DGRAM, 0);
    if (udpSocket == -1) 
    {
        std::cerr << "Socket creation failed: " << strerror(errno) << "..." << std::endl;
        return 1;
    }

    int reuse = 1;
    if (setsockopt(udpSocket, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse)) < 0) 
    {
        std::cerr << "SO_REUSEPORT failed: " << strerror(errno) << std::endl;
        return 1;
    }

    sockaddr_in serv_addr = { .sin_family = AF_INET,
             .sin_port = htons(2053),
             .sin_addr = { htonl(INADDR_ANY) },
           };

    if (bind(udpSocket, reinterpret_cast<struct sockaddr*>(&serv_addr), sizeof(serv_addr)) != 0) 
    {
        std::cerr << "Bind failed: " << strerror(errno) << std::endl;
        return 1;
    }

    int bytesRead;
    char buffer[512];
    socklen_t clientAddrLen = sizeof(clientAddress);

    while (true) 
    {
        bytesRead = recvfrom(udpSocket, buffer, sizeof(buffer), 0, reinterpret_cast<struct sockaddr*>(&clientAddress), &clientAddrLen);
        if (bytesRead < 0) 
        {
            perror("Error receiving data");
            continue; 
        }

        try 
        {
            dns::BytePacketBuffer packetBuffer;
            memcpy(packetBuffer.buffer, buffer, bytesRead);
            packetBuffer.position = 0;

            auto dnsPacketOpt = dns::packet::DnsPacket::from_buffer(packetBuffer);
            if (!dnsPacketOpt) 
            {
                std::cerr << "Failed to parse DNS packet" << std::endl;
                continue;
            }

            dns::packet::DnsPacket query_packet = *dnsPacketOpt;

            dns::packet::DnsPacket response;
            response.header = query_packet.header;
            response.header.response = true;

            if (query_packet.header.opcode != 0)
            {
                response.header.rescode = dns::header::ResultCode::NOTIMP;
            }
            else 
            {
                response.questions = query_packet.questions;

                if (!resolver_address_str.empty())
                {
                    try 
                    {
                        for (const auto& question : query_packet.questions)
                        {
                            dns::packet::DnsPacket single_query_packet;
                            single_query_packet.header.id.value_or(0);
                            single_query_packet.header.recursion_desired = true;
                            single_query_packet.questions.push_back(question);

                            dns::packet::DnsPacket resolver_response = forward_query(resolver_address_str, single_query_packet);
                            
                            for (const auto& ans : resolver_response.answers)
                            {
                                response.answers.push_back(ans);
                            }
                        }
                        response.header.rescode = dns::header::ResultCode::NOERROR;
                    }
                    catch (const std::exception& e)
                    {
                        std::cerr << "Error forwarding query: " << e.what() << std::endl;
                        response.header.rescode = dns::header::ResultCode::SERVFAIL;
                    }
                }
                else 
                {
                    for (const auto& question : query_packet.questions)
                    {
                        dns::record::DnsRecord rec;
                        rec.value = dns::record::DnsRecordA
                        {
                            .domain = question.name,
                            .addr = {127, 0, 0, 1}, 
                            .ttl = 3600
                        };
                        response.answers.push_back(rec);
                    }
                }

                if (response.answers.empty())
                {
                    response.header.rescode = dns::header::ResultCode::NXDOMAIN;
                }
                else 
                {
                    response.header.rescode = dns::header::ResultCode::NOERROR;
                }
            }

            response.header.answers = static_cast<uint16_t>(response.answers.size());
            response.header.questions = static_cast<uint16_t>(response.questions.size());

            dns::BytePacketBuffer outBuffer;
            response.write(outBuffer);

            sendto(udpSocket, outBuffer.buffer, outBuffer.position, 0, reinterpret_cast<struct sockaddr*>(&clientAddress), clientAddrLen);
        }
        catch (const std::exception& e)
        {
            std::cerr << "Exception: " << e.what() << std::endl;
            continue; 
        }
    }

    close(udpSocket);

    return 0;
}
