# Deep Q-Learning Network Security Agent Documentation

## Overview
The `CalderaDQNAgent` class in `Agent.py` implements a Deep Q-Learning (DQN) algorithm that integrates with the Caldera attack framework and NetworkEnvironment for network security applications.

## Key Features

### 1. Deep Q-Learning Algorithm
- **Experience Replay**: Stores and replays past experiences to break correlation and improve sample efficiency
- **Target Network**: Uses a separate target network for stable Q-value estimation
- **Epsilon-Greedy Exploration**: Balances exploration and exploitation during training
- **Double Network Architecture**: Main Q-network for action selection, target network for value computation

### 2. Caldera Integration
The agent integrates with the Caldera attack framework to execute real security actions:

#### Action Mappings
- **0 - Monitor**: Passive reconnaissance and monitoring
- **1 - Block**: Defensive response to block suspicious traffic
- **2 - Allow**: Explicitly allow traffic to continue
- **3 - Throttle**: Traffic shaping and bandwidth control
- **4 - Alert**: Generate security alerts and incident response

#### Caldera Operations
Each agent action triggers corresponding Caldera operations:
- **Monitor** → `passive_reconnaissance`
- **Block** → `defensive_response`
- **Allow** → `normal_operation`
- **Throttle** → `traffic_shaping`
- **Alert** → `incident_response`

### 3. Network Environment Integration
- **State Space**: 25-dimensional network features from Environment.py
- **Reward Enhancement**: Combines environment rewards with Caldera execution feedback
- **Real-time Analysis**: Processes actual network traffic from pcap files

## Architecture

### DQNetwork
```python
class DQNetwork(nn.Module):
    def __init__(self, state_size=25, action_size=5, hidden_size=256):
        # 4-layer fully connected network
        # Input: Network state features
        # Output: Q-values for each action
```

### ReplayBuffer
```python
class ReplayBuffer:
    def __init__(self, capacity=10000):
        # Stores (state, action, reward, next_state, done) tuples
        # Enables experience replay for stable learning
```

## Training Process

1. **Initialize**: Set up Q-network, target network, and replay buffer
2. **Collect Experience**: Execute actions in environment and store transitions
3. **Sample Batch**: Randomly sample from replay buffer
4. **Update Q-Network**: Train using DQN loss function
5. **Update Target**: Periodically copy weights to target network
6. **Decay Epsilon**: Gradually reduce exploration rate

## Enhanced Reward System

The agent uses a sophisticated reward calculation that considers:

### Base Rewards
- Environment rewards from NetworkEnvironment
- Successful Caldera action execution (+2.0)

### Action-Specific Rewards
- **Block Action**: +5.0 for blocking during port scans, +3.0 for high failed connections
- **Alert Action**: +4.0 for unusual flag patterns, +3.0 for high SYN attempts
- **Monitor Action**: +0.5 for continued observation
- **Throttle Action**: +2.0 when high traffic detected

### Penalties
- Unnecessary blocking (-1.0)
- False alerts (-0.5)
- High CPU usage (-1.0)
- High memory usage (-1.0)

### Stability Bonus
- +1.0 for maintaining stable network metrics

## Usage Examples

### Basic Training
```python
from src.Agent import CalderaDQNAgent

# Initialize agent
agent = CalderaDQNAgent(
    state_size=25,
    action_size=5,
    learning_rate=1e-3,
    epsilon_start=1.0,
    epsilon_end=0.01,
    epsilon_decay=0.995,
    pcap_path="path/to/your/pcap/file.pcap"
)

# Train agent
agent.train(num_episodes=1000, save_interval=100, log_interval=10)

# Evaluate performance
eval_results = agent.evaluate(num_episodes=20)
print(f"Average reward: {eval_results['avg_reward']:.2f}")
```

### Custom Configuration
```python
# Advanced configuration
agent = CalderaDQNAgent(
    state_size=25,
    action_size=5,
    learning_rate=5e-4,
    gamma=0.99,                    # Discount factor
    epsilon_start=1.0,             # Initial exploration
    epsilon_end=0.01,              # Final exploration
    epsilon_decay=0.995,           # Decay rate
    batch_size=64,                 # Training batch size
    buffer_size=50000,             # Replay buffer capacity
    target_update_freq=100,        # Target network update frequency
    caldera_config={
        "server_url": "http://localhost:8888",
        "username": "red",
        "password": "admin"
    }
)
```

### Model Persistence
```python
# Save trained model
agent.save_model("dqn_security_agent.pth")

# Load pre-trained model
agent.load_model("dqn_security_agent.pth")
```

## Key Hyperparameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `learning_rate` | 1e-3 | Learning rate for Q-network optimizer |
| `gamma` | 0.99 | Discount factor for future rewards |
| `epsilon_start` | 1.0 | Initial exploration probability |
| `epsilon_end` | 0.01 | Final exploration probability |
| `epsilon_decay` | 0.995 | Rate of epsilon decay per episode |
| `batch_size` | 32 | Number of experiences sampled per update |
| `buffer_size` | 10000 | Maximum capacity of replay buffer |
| `target_update_freq` | 100 | Steps between target network updates |

## Performance Monitoring

The agent tracks several metrics during training:
- **Episode Rewards**: Total reward per episode
- **Episode Lengths**: Number of steps per episode
- **Q-Loss**: Mean squared error of Q-value predictions
- **Epsilon**: Current exploration rate
- **Replay Buffer Size**: Number of stored experiences

### Visualization
```python
# Plot training progress
agent.plot_training_progress("training_results.png")
```

## Advantages of DQN over A2C

1. **Sample Efficiency**: Experience replay improves data utilization
2. **Stability**: Target network reduces learning instability
3. **Simplicity**: Single Q-value prediction vs. separate actor-critic
4. **Memory**: Can learn from past experiences multiple times
5. **Convergence**: Often more stable convergence properties

## Integration Benefits

1. **Real Security Actions**: Caldera integration enables actual defensive operations
2. **Realistic Training**: Uses real network traffic data from pcap files
3. **Comprehensive State**: 25 network features provide rich state representation
4. **Adaptive Rewards**: Enhanced reward system guides learning toward security objectives
5. **Scalable**: Can handle large-scale network environments

## Testing

Run the comprehensive test suite:
```bash
python test_agent.py
```

Run training demonstration:
```bash
python demo_dqn.py
```

## File Structure
```
src/
├── Agent.py              # Main DQN agent implementation
├── Environment.py        # Network environment
├── caldera_attack_module.py  # Caldera integration
test_agent.py             # Comprehensive test suite
demo_dqn.py              # Training demonstration
```

This DQN implementation provides a robust foundation for learning network security policies through reinforcement learning while maintaining integration with real security frameworks and network data.
