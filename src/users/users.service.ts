import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { User, UserRole } from './user.entity';

@Injectable()
export class UsersService {
  constructor(
    @InjectRepository(User)
    private readonly usersRepository: Repository<User>,
  ) {}

  async createUser(email: string, password: string, role: UserRole) {
    const user = this.usersRepository.create({ email, password, role });
    return this.usersRepository.save(user);
  }

  findByEmail(email: string) {
    return this.usersRepository.findOne({ where: { email } });
  }

  findById(id: string) {
    return this.usersRepository.findOne({ where: { id } });
  }

  async saveRefreshToken(userId: string, hashedRefreshToken: string) {
    await this.usersRepository.update(userId, { hashedRefreshToken });
  }

  async clearRefreshToken(userId: string) {
    await this.usersRepository.update(userId, { hashedRefreshToken: null });
  }

  stripSensitive(user: User) {
    if (!user) return null;
    // ensure we never leak password or refresh tokens
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { password, hashedRefreshToken, ...safe } = user;
    return safe;
  }
}
