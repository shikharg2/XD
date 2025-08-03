# Network Environment Documentation

## Overview
The `NetworkEnvironment` class in `Environment.py` is a fully-featured network analysis environment built with OpenAI Gymnasium. It extracts comprehensive network features from pcap files and provides a reinforcement learning interface for network security applications.

## Features Extracted

### 1. Packet Statistics (10 features)
- **SYN Rate**: Proportion of SYN packets (connection initiation)
- **ACK Rate**: Proportion of ACK packets (acknowledgments)
- **FIN Rate**: Proportion of FIN packets (connection termination)
- **RST Rate**: Proportion of RST packets (connection reset)
- **TCP Ratio**: Proportion of TCP packets
- **UDP Ratio**: Proportion of UDP packets
- **ICMP Ratio**: Proportion of ICMP packets
- **Avg Packet Size**: Average size of packets in bytes
- **Total Bytes**: Total bytes in current window
- **Packet Rate**: Packets per second

### 2. Flow-Level Features (6 features)
- **Active Flows**: Number of unique network flows
- **Avg Flow Duration**: Average duration of flows in seconds
- **Avg Flow Packets**: Average number of packets per flow
- **Avg Flow Bytes**: Average bytes per flow
- **Max Flow Duration**: Maximum flow duration
- **Flow Rate**: Rate of new flows creation

### 3. Connection Attempts (3 features)
- **SYN Attempts**: Number of connection attempts
- **Failed Connections**: Number of failed connection attempts
- **Connection Success Rate**: Ratio of successful connections

### 4. Active Services & Ports (4 features)
- **Unique Src Ports**: Number of unique source ports
- **Unique Dst Ports**: Number of unique destination ports
- **Common Services**: Number of common service ports detected
- **Port Scan Indicator**: Binary indicator for potential port scanning

### 5. Resource Usage (2 features)
- **CPU Percent**: Current CPU usage percentage
- **Memory Percent**: Current memory usage percentage

## Usage Examples

### Basic Usage
```python
from src.Environment import NetworkEnvironment

# Create environment
env = NetworkEnvironment(
    pcap_path="/path/to/your/pcap/file.pcap",
    window_size=100  # Analyze 100 packets per step
)

# Reset environment
state, info = env.reset()
print(f"State shape: {state.shape}")  # Should be (25,)

# Take actions
for i in range(10):
    action = env.action_space.sample()  # Random action
    next_state, reward, done, truncated, info = env.step(action)
    
    if done:
        break
```

### Action Space
The environment supports 5 discrete actions:
- **0**: Monitor - Continue observing network traffic
- **1**: Block - Block suspicious traffic
- **2**: Allow - Explicitly allow traffic
- **3**: Throttle - Reduce bandwidth for traffic
- **4**: Alert - Generate security alert

### Custom Reward Function
You can customize the reward function in `_calculate_reward()` method based on your specific use case:

```python
def _calculate_reward(self, action) -> float:
    base_reward = 1.0
    current_state = self._get_state()
    
    # Example: Reward blocking when high failure rate detected
    if current_state[17] > 0.5:  # High connection failure rate
        if action == 1:  # Block action
            base_reward += 5.0
        else:
            base_reward -= 2.0
    
    return base_reward
```

## Installation Requirements

Install the required packages:
```bash
pip install gymnasium scapy psutil numpy pandas
```

## File Structure
```
src/
├── Environment.py          # Main environment class
test_environment.py         # Basic functionality test
demo_features.py           # Detailed feature demonstration
requirements.txt           # Package dependencies
```

## Testing
Run the test scripts to verify everything works:

```bash
# Basic functionality test
python test_environment.py

# Detailed feature demonstration
python demo_features.py
```

## Key Benefits

1. **Comprehensive Feature Set**: 25 different network security features
2. **Real PCAP Analysis**: Works with actual network capture files
3. **Gymnasium Compatible**: Standard RL interface for easy integration
4. **Configurable Window Size**: Adjustable packet analysis window
5. **Resource Monitoring**: Real-time system resource tracking
6. **Flow-based Analysis**: Advanced network flow detection and analysis

## Use Cases

- **Network Intrusion Detection**: Train RL agents to detect malicious activity
- **Traffic Analysis**: Analyze network patterns and behaviors
- **Security Monitoring**: Real-time network security assessment
- **Anomaly Detection**: Identify unusual network patterns
- **Traffic Classification**: Classify different types of network traffic

## Performance Notes

- The environment loads the entire pcap file into memory for fast access
- Processing time depends on pcap file size and window_size parameter
- Consider using smaller window sizes for real-time applications
- Flow preprocessing is done once during initialization for efficiency

## Extending the Environment

You can easily extend the environment by:
1. Adding new feature extraction methods
2. Modifying the reward function for your specific use case
3. Implementing custom action handlers
4. Adding new packet analysis techniques

The modular design makes it easy to customize for specific network security applications.
