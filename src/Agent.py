import torch
import torch.nn as nn
import torch.optim as optim
import torch.nn.functional as F
import numpy as np
import matplotlib.pyplot as plt
from collections import deque
import logging
import time
import random
from typing import Dict, List, Tuple, Optional, Any
import json
from datetime import datetime

# Import local modules
from Environment import NetworkEnvironment
from caldera_attack_module import CalderaAttack


class DQNetwork(nn.Module):
    """
    Deep Q-Network for DQN algorithm.
    
    The network outputs Q-values for each action given a state.
    """
    
    def __init__(self, state_size: int, action_size: int, hidden_size: int = 256):
        super(DQNetwork, self).__init__()
        
        self.fc1 = nn.Linear(state_size, hidden_size)
        self.fc2 = nn.Linear(hidden_size, hidden_size)
        self.fc3 = nn.Linear(hidden_size, hidden_size)
        self.fc4 = nn.Linear(hidden_size, action_size)
        
        # Dropout for regularization
        self.dropout = nn.Dropout(0.2)
        
    def forward(self, state):
        """Forward pass through the network"""
        x = F.relu(self.fc1(state))
        x = self.dropout(x)
        x = F.relu(self.fc2(x))
        x = self.dropout(x)
        x = F.relu(self.fc3(x))
        q_values = self.fc4(x)
        
        return q_values


class ReplayBuffer:
    """Experience replay buffer for DQN"""
    
    def __init__(self, capacity: int):
        self.buffer = deque(maxlen=capacity)
    
    def push(self, state, action, reward, next_state, done):
        """Add experience to buffer"""
        self.buffer.append((state, action, reward, next_state, done))
    
    def sample(self, batch_size: int):
        """Sample a batch of experiences"""
        batch = random.sample(self.buffer, batch_size)
        state, action, reward, next_state, done = map(np.stack, zip(*batch))
        return state, action, reward, next_state, done
    
    def __len__(self):
        return len(self.buffer)


class CalderaDQNAgent:
    """
    DQN Agent that integrates with Caldera attack module and NetworkEnvironment.
    
    The agent uses the Deep Q-Learning algorithm to learn optimal network security actions
    while leveraging Caldera for attack simulation and the NetworkEnvironment
    for state representation and reward calculation.
    """
    
    def __init__(self, 
                 state_size: int = 25,
                 action_size: int = 5,
                 learning_rate: float = 1e-3,
                 gamma: float = 0.99,
                 epsilon_start: float = 1.0,
                 epsilon_end: float = 0.01,
                 epsilon_decay: float = 0.995,
                 batch_size: int = 32,
                 buffer_size: int = 10000,
                 target_update_freq: int = 100,
                 caldera_config: Dict = None,
                 pcap_path: str = "/Users/shikhar/Desktop/RL_Self_Learning/Artifacts/example.pcap"):
        
        self.state_size = state_size
        self.action_size = action_size
        self.learning_rate = learning_rate
        self.gamma = gamma
        self.epsilon = epsilon_start
        self.epsilon_end = epsilon_end
        self.epsilon_decay = epsilon_decay
        self.batch_size = batch_size
        self.target_update_freq = target_update_freq
        
        # Device configuration
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        print(f"Using device: {self.device}")
        
        # Initialize Q-networks (main and target)
        self.q_network = DQNetwork(state_size, action_size).to(self.device)
        self.target_q_network = DQNetwork(state_size, action_size).to(self.device)
        self.optimizer = optim.Adam(self.q_network.parameters(), lr=learning_rate)
        
        # Initialize target network with same weights as main network
        self.target_q_network.load_state_dict(self.q_network.state_dict())
        
        # Experience replay buffer
        self.replay_buffer = ReplayBuffer(buffer_size)
        
        # Initialize environment
        self.env = NetworkEnvironment(pcap_path=pcap_path)
        
        # Initialize Caldera attack module
        if caldera_config is None:
            caldera_config = {
                "server_url": "http://localhost:8888",
                "username": "red",
                "password": "admin",
                "verify_ssl": False
            }
        
        self.caldera = CalderaAttack(**caldera_config)
        self.caldera_authenticated = False
        
        # Action mappings between environment and Caldera
        self.action_mapping = {
            0: "monitor",      # Continue monitoring
            1: "block",        # Block suspicious traffic
            2: "allow",        # Allow traffic
            3: "throttle",     # Throttle bandwidth
            4: "alert"         # Generate alert
        }
        
        # Caldera action mappings
        self.caldera_actions = {
            "monitor": "passive_reconnaissance",
            "block": "defensive_response", 
            "allow": "normal_operation",
            "throttle": "traffic_shaping",
            "alert": "incident_response"
        }
        
        # Training history
        self.episode_rewards = []
        self.episode_lengths = []
        self.q_losses = []
        self.epsilon_history = []
        
        # Current episode tracking
        self.current_episode = 0
        self.total_steps = 0
        self.update_count = 0
        
        # Attack scenario tracking
        self.active_operations = []
        self.operation_results = []
        
        # Setup logging
        logging.basicConfig(level=logging.INFO)
        self.logger = logging.getLogger(__name__)
        
    def authenticate_caldera(self) -> bool:
        """Authenticate with Caldera server"""
        try:
            self.caldera_authenticated = self.caldera.authenticate()
            if self.caldera_authenticated:
                self.logger.info("Successfully authenticated with Caldera")
            else:
                self.logger.warning("Failed to authenticate with Caldera - operating in simulation mode")
            return self.caldera_authenticated
        except Exception as e:
            self.logger.warning(f"Caldera authentication error: {e} - operating in simulation mode")
            return False
    
    def get_action(self, state: np.ndarray, training: bool = True) -> int:
        """
        Select action using epsilon-greedy policy for DQN.
        
        Args:
            state: Current environment state
            training: Whether in training mode (affects exploration)
            
        Returns:
            Selected action index
        """
        if training and random.random() < self.epsilon:
            # Random action (exploration)
            return random.randint(0, self.action_size - 1)
        else:
            # Greedy action selection (exploitation)
            state_tensor = torch.FloatTensor(state).unsqueeze(0).to(self.device)
            with torch.no_grad():
                q_values = self.q_network(state_tensor)
                return q_values.argmax().item()
    
    def execute_caldera_action(self, action: int, state: np.ndarray) -> Dict[str, Any]:
        """
        Execute corresponding Caldera action based on agent's decision.
        
        Args:
            action: Action index from agent
            state: Current network state
            
        Returns:
            Dictionary containing execution results
        """
        action_name = self.action_mapping[action]
        caldera_action = self.caldera_actions.get(action_name, "monitor")
        
        result = {
            "action": action_name,
            "caldera_action": caldera_action,
            "timestamp": datetime.now().isoformat(),
            "success": False,
            "operation_id": None,
            "details": {}
        }
        
        if not self.caldera_authenticated:
            # Simulate action execution
            result["success"] = True
            result["details"] = {"mode": "simulation", "action_executed": action_name}
            self.logger.info(f"Simulated action: {action_name}")
            return result
        
        try:
            # Execute different types of actions based on the decision
            if action_name == "monitor":
                # Passive monitoring - get current agents and operations
                agents = self.caldera.get_agents()
                operations = self.caldera.get_operations() if hasattr(self.caldera, 'get_operations') else []
                result["details"] = {"agents": len(agents), "operations": len(operations)}
                result["success"] = True
                
            elif action_name == "block":
                # Create defensive operation if threat detected
                if state[22] > 0.5:  # High port scan indicator
                    operation_id = self.caldera.create_operation(
                        name=f"Defensive_Response_{self.total_steps}",
                        adversary_id="basic_defensive",
                        group="blue"
                    )
                    if operation_id:
                        result["operation_id"] = operation_id
                        result["success"] = True
                        self.active_operations.append(operation_id)
                
            elif action_name == "alert":
                # Generate security alert and potentially start investigation
                if np.mean(state[16:19]) > 0.3:  # High connection failure indicators
                    operation_id = self.caldera.create_operation(
                        name=f"Security_Investigation_{self.total_steps}",
                        adversary_id="investigation",
                        group="blue"
                    )
                    if operation_id:
                        result["operation_id"] = operation_id
                        result["success"] = True
                        self.active_operations.append(operation_id)
            
            else:
                # For allow and throttle actions, just log the decision
                result["success"] = True
                result["details"] = {"action_type": action_name, "state_context": state[:5].tolist()}
                
        except Exception as e:
            self.logger.error(f"Error executing Caldera action: {e}")
            result["error"] = str(e)
        
        return result
    
    def calculate_enhanced_reward(self, action: int, state: np.ndarray, next_state: np.ndarray, 
                                 env_reward: float, caldera_result: Dict) -> float:
        """
        Calculate enhanced reward incorporating Caldera feedback.
        
        Args:
            action: Action taken
            state: Previous state
            next_state: Current state  
            env_reward: Base reward from environment
            caldera_result: Result from Caldera action execution
            
        Returns:
            Enhanced reward value
        """
        reward = env_reward
        
        # Bonus for successful Caldera action execution
        if caldera_result.get("success", False):
            reward += 2.0
        
        # Action-specific rewards based on network state
        action_name = self.action_mapping[action]
        
        if action_name == "block":
            # Reward blocking when there's suspicious activity
            if state[22] > 0.5:  # Port scan detected
                reward += 5.0
            if state[17] > 0.5:  # High failed connections
                reward += 3.0
            else:
                reward -= 1.0  # Penalty for unnecessary blocking
                
        elif action_name == "alert":
            # Reward alerts for anomalous patterns
            if np.mean(state[0:4]) > 0.3:  # Unusual flag patterns
                reward += 4.0
            if state[16] > 10:  # High SYN attempts
                reward += 3.0
            else:
                reward -= 0.5  # Small penalty for false alerts
                
        elif action_name == "monitor":
            # Small reward for continued monitoring
            reward += 0.5
            
        elif action_name == "throttle":
            # Reward throttling when bandwidth is high
            if state[8] > np.percentile(state[8:10], 80):  # High traffic
                reward += 2.0
            else:
                reward -= 0.5
        
        # Penalty for degraded network performance
        if next_state[24] > 90:  # High CPU usage
            reward -= 1.0
        if next_state[23] > 95:  # Very high memory usage
            reward -= 1.0
        
        # Bonus for maintaining network stability
        if np.std(next_state[0:10]) < np.std(state[0:10]):  # More stable metrics
            reward += 1.0
        
        return reward
    
    def update_q_network(self) -> Dict[str, float]:
        """
        Update the Q-network using experience replay and DQN algorithm.
        
        Returns:
            Dictionary containing loss values
        """
        if len(self.replay_buffer) < self.batch_size:
            return {"q_loss": 0.0}
        
        # Sample batch from replay buffer
        states, actions, rewards, next_states, dones = self.replay_buffer.sample(self.batch_size)
        
        # Convert to tensors
        states = torch.FloatTensor(states).to(self.device)
        actions = torch.LongTensor(actions).to(self.device)
        rewards = torch.FloatTensor(rewards).to(self.device)
        next_states = torch.FloatTensor(next_states).to(self.device)
        dones = torch.BoolTensor(dones).to(self.device)
        
        # Current Q-values
        current_q_values = self.q_network(states).gather(1, actions.unsqueeze(1))
        
        # Next Q-values from target network
        with torch.no_grad():
            next_q_values = self.target_q_network(next_states).max(1)[0]
            target_q_values = rewards + (self.gamma * next_q_values * (~dones))
        
        # Compute loss
        loss = F.mse_loss(current_q_values.squeeze(), target_q_values)
        
        # Optimize
        self.optimizer.zero_grad()
        loss.backward()
        
        # Gradient clipping for stability
        torch.nn.utils.clip_grad_norm_(self.q_network.parameters(), 1.0)
        
        self.optimizer.step()
        
        # Store loss for monitoring
        self.q_losses.append(loss.item())
        
        # Update epsilon
        if self.epsilon > self.epsilon_end:
            self.epsilon *= self.epsilon_decay
        
        self.epsilon_history.append(self.epsilon)
        self.update_count += 1
        
        # Update target network
        if self.update_count % self.target_update_freq == 0:
            self.target_q_network.load_state_dict(self.q_network.state_dict())
        
        return {"q_loss": loss.item(), "epsilon": self.epsilon}
    
    def train_episode(self, max_steps: int = 1000) -> Dict[str, Any]:
        """
        Train the agent for one episode using DQN.
        
        Args:
            max_steps: Maximum steps per episode
            
        Returns:
            Episode statistics
        """
        state, _ = self.env.reset()
        
        episode_reward = 0
        episode_length = 0
        caldera_results = []
        total_loss = 0
        loss_count = 0
        
        for step in range(max_steps):
            # Get action from agent
            action = self.get_action(state, training=True)
            
            # Execute action in environment
            next_state, env_reward, done, truncated, info = self.env.step(action)
            
            # Execute corresponding Caldera action
            caldera_result = self.execute_caldera_action(action, state)
            
            # Calculate enhanced reward
            enhanced_reward = self.calculate_enhanced_reward(
                action, state, next_state, env_reward, caldera_result
            )
            
            # Store experience in replay buffer
            self.replay_buffer.push(state, action, enhanced_reward, next_state, done or truncated)
            
            # Update Q-network
            if len(self.replay_buffer) >= self.batch_size:
                update_info = self.update_q_network()
                total_loss += update_info.get("q_loss", 0)
                loss_count += 1
            
            episode_reward += enhanced_reward
            episode_length += 1
            self.total_steps += 1
            caldera_results.append(caldera_result)
            
            state = next_state
            
            if done or truncated:
                break
        
        # Store episode statistics
        self.episode_rewards.append(episode_reward)
        self.episode_lengths.append(episode_length)
        self.current_episode += 1
        
        avg_loss = total_loss / loss_count if loss_count > 0 else 0.0
        
        return {
            "episode": self.current_episode,
            "reward": episode_reward,
            "length": episode_length,
            "avg_loss": avg_loss,
            "epsilon": self.epsilon,
            "caldera_results": caldera_results,
            "total_steps": self.total_steps
        }
    
    def train(self, num_episodes: int = 1000, save_interval: int = 100, 
              log_interval: int = 10) -> None:
        """
        Train the agent for multiple episodes using DQN.
        
        Args:
            num_episodes: Number of episodes to train
            save_interval: How often to save the model
            log_interval: How often to log progress
        """
        print(f"Starting DQN training for {num_episodes} episodes...")
        print(f"Initial epsilon: {self.epsilon:.3f}")
        
        # Authenticate with Caldera
        self.authenticate_caldera()
        
        start_time = time.time()
        
        for episode in range(num_episodes):
            episode_stats = self.train_episode()
            
            # Log progress
            if episode % log_interval == 0:
                avg_reward = np.mean(self.episode_rewards[-log_interval:])
                avg_length = np.mean(self.episode_lengths[-log_interval:])
                
                print(f"Episode {episode:4d} | "
                      f"Avg Reward: {avg_reward:8.2f} | "
                      f"Avg Length: {avg_length:6.1f} | "
                      f"Epsilon: {self.epsilon:6.3f} | "
                      f"Total Steps: {self.total_steps}")
                
                if len(self.q_losses) > 0:
                    avg_loss = np.mean(self.q_losses[-log_interval*10:])  # More samples for loss
                    print(f"           | "
                          f"Avg Q-Loss: {avg_loss:8.6f} | "
                          f"Buffer Size: {len(self.replay_buffer):6d}")
            
            # Save model
            if episode % save_interval == 0 and episode > 0:
                self.save_model(f"dqn_agent_episode_{episode}.pth")
                print(f"Model saved at episode {episode}")
        
        total_time = time.time() - start_time
        print(f"\nTraining completed in {total_time:.2f} seconds")
        print(f"Total episodes: {num_episodes}")
        print(f"Total steps: {self.total_steps}")
        print(f"Final epsilon: {self.epsilon:.3f}")
        print(f"Average reward: {np.mean(self.episode_rewards):.2f}")
        
        # Save final model
        self.save_model("dqn_agent_final.pth")
        
        # Cleanup Caldera operations
        if self.active_operations:
            self.caldera.cleanup_operations(self.active_operations)
    
    def evaluate(self, num_episodes: int = 10) -> Dict[str, Any]:
        """
        Evaluate the trained DQN agent.
        
        Args:
            num_episodes: Number of episodes to evaluate
            
        Returns:
            Evaluation statistics
        """
        print(f"Evaluating DQN agent for {num_episodes} episodes...")
        
        eval_rewards = []
        eval_lengths = []
        eval_actions = []
        
        # Save current epsilon and set to 0 for evaluation (no exploration)
        original_epsilon = self.epsilon
        self.epsilon = 0.0
        
        for episode in range(num_episodes):
            state, _ = self.env.reset()
            episode_reward = 0
            episode_length = 0
            episode_actions = []
            
            done = False
            while not done:
                action = self.get_action(state, training=False)
                next_state, reward, done, truncated, _ = self.env.step(action)
                
                episode_reward += reward
                episode_length += 1
                episode_actions.append(action)
                
                state = next_state
                
                if truncated:
                    break
            
            eval_rewards.append(episode_reward)
            eval_lengths.append(episode_length)
            eval_actions.extend(episode_actions)
        
        # Restore original epsilon
        self.epsilon = original_epsilon
        
        return {
            "avg_reward": np.mean(eval_rewards),
            "std_reward": np.std(eval_rewards),
            "avg_length": np.mean(eval_lengths),
            "action_distribution": np.bincount(eval_actions, minlength=self.action_size) / len(eval_actions)
        }
    
    def save_model(self, filepath: str) -> None:
        """Save the trained DQN model"""
        torch.save({
            'q_network_state_dict': self.q_network.state_dict(),
            'target_q_network_state_dict': self.target_q_network.state_dict(),
            'optimizer_state_dict': self.optimizer.state_dict(),
            'episode_rewards': self.episode_rewards,
            'current_episode': self.current_episode,
            'total_steps': self.total_steps,
            'epsilon': self.epsilon,
            'update_count': self.update_count
        }, filepath)
        print(f"DQN model saved to {filepath}")
    
    def load_model(self, filepath: str) -> None:
        """Load a saved DQN model"""
        checkpoint = torch.load(filepath, map_location=self.device)
        self.q_network.load_state_dict(checkpoint['q_network_state_dict'])
        self.target_q_network.load_state_dict(checkpoint['target_q_network_state_dict'])
        self.optimizer.load_state_dict(checkpoint['optimizer_state_dict'])
        self.episode_rewards = checkpoint['episode_rewards']
        self.current_episode = checkpoint['current_episode']
        self.total_steps = checkpoint['total_steps']
        self.epsilon = checkpoint['epsilon']
        self.update_count = checkpoint['update_count']
        print(f"DQN model loaded from {filepath}")
    
    def plot_training_progress(self, save_path: str = "dqn_training_progress.png") -> None:
        """Plot DQN training progress"""
        fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(15, 10))
        
        # Episode rewards
        ax1.plot(self.episode_rewards)
        ax1.set_title('Episode Rewards')
        ax1.set_xlabel('Episode')
        ax1.set_ylabel('Reward')
        ax1.grid(True)
        
        # Episode lengths
        ax2.plot(self.episode_lengths)
        ax2.set_title('Episode Lengths')
        ax2.set_xlabel('Episode')
        ax2.set_ylabel('Steps')
        ax2.grid(True)
        
        # Q-loss
        if self.q_losses:
            ax3.plot(self.q_losses)
            ax3.set_title('Q-Network Loss')
            ax3.set_xlabel('Update Step')
            ax3.set_ylabel('Loss')
            ax3.grid(True)
        
        # Epsilon decay
        if self.epsilon_history:
            ax4.plot(self.epsilon_history)
            ax4.set_title('Epsilon Decay')
            ax4.set_xlabel('Update Step')
            ax4.set_ylabel('Epsilon')
            ax4.grid(True)
        
        plt.tight_layout()
        plt.savefig(save_path)
        plt.show()
        print(f"DQN training progress plot saved to {save_path}")


# Example usage and training script
def main():
    """Main training script"""
    
    # Initialize DQN agent
    agent = CalderaDQNAgent(
        state_size=25,
        action_size=5,
        learning_rate=1e-3,
        pcap_path="/Users/shikhar/Desktop/RL_Self_Learning/Artifacts/example.pcap"
    )
    
    # Train agent
    agent.train(num_episodes=500, save_interval=50, log_interval=10)
    
    # Evaluate agent
    eval_results = agent.evaluate(num_episodes=10)
    print("\nEvaluation Results:")
    print(f"Average Reward: {eval_results['avg_reward']:.2f} ± {eval_results['std_reward']:.2f}")
    print(f"Average Length: {eval_results['avg_length']:.1f}")
    print(f"Action Distribution: {eval_results['action_distribution']}")
    
    # Plot training progress
    agent.plot_training_progress()


if __name__ == "__main__":
    main()
