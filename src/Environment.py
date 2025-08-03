import gymnasium as gym
import numpy as np
import pandas as pd
from scapy.all import rdpcap, TCP, UDP, IP, ICMP
from collections import defaultdict, Counter
import psutil
import time
from typing import Dict, List, Tuple, Any
import socket
import threading
import logging

class NetworkEnvironment(gym.Env):
    """
    A network environment that analyzes pcap files and provides network state features.
    
    State Space includes:
    - Packet statistics (SYN/ACK rates, traffic volume)
    - Flow-level features (duration, packet size)
    - Connection attempts
    - Active services and open ports
    - Resource usage (CPU, memory, bandwidth)
    """
    
    def __init__(self, pcap_path: str = "/path/to/captured/example.pcap", window_size: int = 100):
        super(NetworkEnvironment, self).__init__()
        
        self.pcap_path = pcap_path
        self.window_size = window_size  # Number of packets to analyze per step
        self.current_packet_index = 0
        
        # Load pcap file
        self.packets = []
        self.flows = defaultdict(list)
        self.connections = defaultdict(dict)
        
        # State space dimensions
        self.state_size = 25  # Total features in state vector
        
        # Define action and observation spaces
        self.action_space = gym.spaces.Discrete(5)  # 5 possible actions (monitor, block, allow, throttle, alert)
        self.observation_space = gym.spaces.Box(
            low=0.0, 
            high=np.inf, 
            shape=(self.state_size,), 
            dtype=np.float32
        )
        
        # Initialize state tracking
        self.packet_stats = {
            'syn_count': 0,
            'ack_count': 0,
            'fin_count': 0,
            'rst_count': 0,
            'total_packets': 0,
            'total_bytes': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'icmp_packets': 0
        }
        
        self.flow_stats = defaultdict(lambda: {
            'start_time': None,
            'end_time': None,
            'packet_count': 0,
            'byte_count': 0,
            'packets': []
        })
        
        self.connection_attempts = defaultdict(int)
        self.active_ports = set()
        self.services = defaultdict(int)
        
        # Resource monitoring
        self.resource_monitor = ResourceMonitor()
        
        # Load and preprocess pcap file
        self._load_pcap()
        
    def _load_pcap(self):
        """Load and preprocess the pcap file"""
        try:
            print(f"Loading pcap file: {self.pcap_path}")
            self.packets = rdpcap(self.pcap_path)
            print(f"Loaded {len(self.packets)} packets")
            
            # Preprocess packets into flows
            self._preprocess_flows()
            
        except Exception as e:
            print(f"Error loading pcap file: {e}")
            # Create dummy packets for testing if file doesn't exist
            self.packets = []
    
    def _preprocess_flows(self):
        """Preprocess packets into flows based on 5-tuple"""
        for i, packet in enumerate(self.packets):
            if IP in packet:
                # Create flow key (5-tuple)
                flow_key = self._get_flow_key(packet)
                
                # Add packet to flow
                self.flows[flow_key].append({
                    'packet': packet,
                    'timestamp': float(packet.time),
                    'size': len(packet),
                    'index': i
                })
    
    def _get_flow_key(self, packet) -> str:
        """Generate flow key from packet 5-tuple"""
        if IP not in packet:
            return "unknown"
        
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto
        
        src_port = dst_port = 0
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        
        # Normalize flow direction (smaller IP first)
        if src_ip < dst_ip:
            return f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
        else:
            return f"{dst_ip}:{dst_port}-{src_ip}:{src_port}-{protocol}"
    
    def _extract_packet_statistics(self, packets: List) -> Dict[str, float]:
        """Extract packet-level statistics from a window of packets"""
        stats = {
            'syn_rate': 0.0,
            'ack_rate': 0.0,
            'fin_rate': 0.0,
            'rst_rate': 0.0,
            'tcp_ratio': 0.0,
            'udp_ratio': 0.0,
            'icmp_ratio': 0.0,
            'avg_packet_size': 0.0,
            'total_bytes': 0.0,
            'packet_rate': 0.0
        }
        
        if not packets:
            return stats
        
        syn_count = ack_count = fin_count = rst_count = 0
        tcp_count = udp_count = icmp_count = 0
        total_bytes = 0
        
        time_window = 0
        if len(packets) > 1:
            time_window = float(packets[-1].time) - float(packets[0].time)
        
        for packet in packets:
            total_bytes += len(packet)
            
            if TCP in packet:
                tcp_count += 1
                flags = packet[TCP].flags
                if flags & 0x02:  # SYN
                    syn_count += 1
                if flags & 0x10:  # ACK
                    ack_count += 1
                if flags & 0x01:  # FIN
                    fin_count += 1
                if flags & 0x04:  # RST
                    rst_count += 1
            elif UDP in packet:
                udp_count += 1
            elif ICMP in packet:
                icmp_count += 1
        
        packet_count = len(packets)
        
        stats['syn_rate'] = syn_count / packet_count if packet_count > 0 else 0
        stats['ack_rate'] = ack_count / packet_count if packet_count > 0 else 0
        stats['fin_rate'] = fin_count / packet_count if packet_count > 0 else 0
        stats['rst_rate'] = rst_count / packet_count if packet_count > 0 else 0
        stats['tcp_ratio'] = tcp_count / packet_count if packet_count > 0 else 0
        stats['udp_ratio'] = udp_count / packet_count if packet_count > 0 else 0
        stats['icmp_ratio'] = icmp_count / packet_count if packet_count > 0 else 0
        stats['avg_packet_size'] = total_bytes / packet_count if packet_count > 0 else 0
        stats['total_bytes'] = total_bytes
        stats['packet_rate'] = packet_count / time_window if time_window > 0 else 0
        
        return stats
    
    def _extract_flow_features(self) -> Dict[str, float]:
        """Extract flow-level features"""
        features = {
            'active_flows': 0,
            'avg_flow_duration': 0.0,
            'avg_flow_packets': 0.0,
            'avg_flow_bytes': 0.0,
            'max_flow_duration': 0.0,
            'flow_rate': 0.0
        }
        
        if not self.flows:
            return features
        
        durations = []
        packet_counts = []
        byte_counts = []
        
        for flow_packets in self.flows.values():
            if len(flow_packets) < 2:
                continue
                
            duration = flow_packets[-1]['timestamp'] - flow_packets[0]['timestamp']
            packet_count = len(flow_packets)
            byte_count = sum(p['size'] for p in flow_packets)
            
            durations.append(duration)
            packet_counts.append(packet_count)
            byte_counts.append(byte_count)
        
        if durations:
            features['active_flows'] = len(self.flows)
            features['avg_flow_duration'] = np.mean(durations)
            features['avg_flow_packets'] = np.mean(packet_counts)
            features['avg_flow_bytes'] = np.mean(byte_counts)
            features['max_flow_duration'] = np.max(durations)
            features['flow_rate'] = len(durations) / (np.sum(durations) + 1e-6)
        
        return features
    
    def _extract_connection_attempts(self, packets: List) -> Dict[str, float]:
        """Extract connection attempt statistics"""
        features = {
            'syn_attempts': 0,
            'failed_connections': 0,
            'connection_success_rate': 0.0
        }
        
        syn_attempts = 0
        established_connections = 0
        
        for packet in packets:
            if TCP in packet:
                flags = packet[TCP].flags
                if flags & 0x02:  # SYN
                    syn_attempts += 1
                if flags & 0x12:  # SYN-ACK
                    established_connections += 1
        
        features['syn_attempts'] = syn_attempts
        features['failed_connections'] = max(0, syn_attempts - established_connections)
        features['connection_success_rate'] = established_connections / syn_attempts if syn_attempts > 0 else 0
        
        return features
    
    def _extract_port_services(self, packets: List) -> Dict[str, float]:
        """Extract active ports and services information"""
        features = {
            'unique_src_ports': 0,
            'unique_dst_ports': 0,
            'common_services': 0,
            'port_scan_indicator': 0.0
        }
        
        src_ports = set()
        dst_ports = set()
        service_ports = {80, 443, 22, 21, 25, 53, 110, 143, 993, 995}
        
        for packet in packets:
            if TCP in packet:
                src_ports.add(packet[TCP].sport)
                dst_ports.add(packet[TCP].dport)
            elif UDP in packet:
                src_ports.add(packet[UDP].sport)
                dst_ports.add(packet[UDP].dport)
        
        features['unique_src_ports'] = len(src_ports)
        features['unique_dst_ports'] = len(dst_ports)
        features['common_services'] = len(dst_ports.intersection(service_ports))
        
        # Port scan indicator: high number of destination ports from single source
        if len(dst_ports) > 10 and len(src_ports) < 5:
            features['port_scan_indicator'] = 1.0
        
        return features
    
    def _get_resource_usage(self) -> Dict[str, float]:
        """Get current system resource usage"""
        return self.resource_monitor.get_current_usage()
    
    def _get_state(self) -> np.ndarray:
        """Get current state vector"""
        # Get current window of packets
        start_idx = self.current_packet_index
        end_idx = min(start_idx + self.window_size, len(self.packets))
        current_packets = self.packets[start_idx:end_idx]
        
        # Extract all features
        packet_stats = self._extract_packet_statistics(current_packets)
        flow_features = self._extract_flow_features()
        connection_features = self._extract_connection_attempts(current_packets)
        port_features = self._extract_port_services(current_packets)
        resource_features = self._get_resource_usage()
        
        # Combine all features into state vector
        state = np.array([
            # Packet statistics (10 features)
            packet_stats['syn_rate'],
            packet_stats['ack_rate'],
            packet_stats['fin_rate'],
            packet_stats['rst_rate'],
            packet_stats['tcp_ratio'],
            packet_stats['udp_ratio'],
            packet_stats['icmp_ratio'],
            packet_stats['avg_packet_size'],
            packet_stats['total_bytes'],
            packet_stats['packet_rate'],
            
            # Flow features (6 features)
            flow_features['active_flows'],
            flow_features['avg_flow_duration'],
            flow_features['avg_flow_packets'],
            flow_features['avg_flow_bytes'],
            flow_features['max_flow_duration'],
            flow_features['flow_rate'],
            
            # Connection features (3 features)
            connection_features['syn_attempts'],
            connection_features['failed_connections'],
            connection_features['connection_success_rate'],
            
            # Port/Service features (4 features)
            port_features['unique_src_ports'],
            port_features['unique_dst_ports'],
            port_features['common_services'],
            port_features['port_scan_indicator'],
            
            # Resource features (2 features)
            resource_features['cpu_percent'],
            resource_features['memory_percent']
        ], dtype=np.float32)
        
        return state
    
    def reset(self, seed=None, options=None):
        """Reset the environment"""
        super().reset(seed=seed)
        
        self.current_packet_index = 0
        self.flows.clear()
        self.connections.clear()
        self.packet_stats = {key: 0 for key in self.packet_stats}
        self.connection_attempts.clear()
        self.active_ports.clear()
        self.services.clear()
        
        # Reload flows
        if self.packets:
            self._preprocess_flows()
        
        state = self._get_state()
        info = {"total_packets": len(self.packets)}
        
        return state, info
    
    def step(self, action):
        """Take a step in the environment"""
        # Move to next window
        self.current_packet_index += self.window_size
        
        # Check if we've reached the end
        done = self.current_packet_index >= len(self.packets)
        
        # Get new state
        state = self._get_state()
        
        # Calculate reward (placeholder - customize based on your use case)
        reward = self._calculate_reward(action)
        
        # Truncated if we've processed all packets
        truncated = done
        
        info = {
            "packets_processed": min(self.current_packet_index + self.window_size, len(self.packets)),
            "total_packets": len(self.packets),
            "action_taken": action
        }
        
        return state, reward, done, truncated, info
    
    def _calculate_reward(self, action) -> float:
        """Calculate reward based on action taken (customize as needed)"""
        # Placeholder reward function
        # You can customize this based on your specific use case
        base_reward = 1.0
        
        # Example: penalize if too many failed connections detected
        current_state = self._get_state()
        if len(current_state) > 17 and current_state[17] > 0.5:  # High failure rate
            if action == 1:  # Block action
                base_reward += 5.0
            else:
                base_reward -= 2.0
        
        return base_reward
    
    def render(self, mode='human'):
        """Render the environment (optional)"""
        state = self._get_state()
        print(f"Current State: Packet Index {self.current_packet_index}")
        print(f"Active Flows: {state[10]}")
        print(f"SYN Rate: {state[0]:.3f}")
        print(f"Connection Success Rate: {state[17]:.3f}")
        print("---")


class ResourceMonitor:
    """Monitor system resource usage"""
    
    def __init__(self):
        self.start_time = time.time()
        
    def get_current_usage(self) -> Dict[str, float]:
        """Get current CPU and memory usage"""
        try:
            cpu_percent = psutil.cpu_percent(interval=0.1)
            memory = psutil.virtual_memory()
            
            return {
                'cpu_percent': cpu_percent,
                'memory_percent': memory.percent
            }
        except Exception as e:
            logging.warning(f"Error getting resource usage: {e}")
            return {
                'cpu_percent': 0.0,
                'memory_percent': 0.0
            }


# Example usage
if __name__ == "__main__":
    # Create environment with pcap file
    env = NetworkEnvironment(pcap_path="/Users/shikhar/Desktop/RL_Self_Learning/Artifacts/example.pcap")
    
    # Reset environment
    state, info = env.reset()
    print(f"Initial state shape: {state.shape}")
    print(f"Initial info: {info}")
    
    # Take a few steps
    for i in range(5):
        action = env.action_space.sample()  # Random action
        state, reward, done, truncated, info = env.step(action)
        
        print(f"Step {i+1}:")
        print(f"  Action: {action}")
        print(f"  Reward: {reward}")
        print(f"  Done: {done}")
        print(f"  Info: {info}")
        
        if done:
            break
    
    env.close()
